package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-chi/chi/v5"

	"ssl-center/internal/acme"
	"ssl-center/internal/auth"
	"ssl-center/internal/backup"
	"ssl-center/internal/caddy"
	"ssl-center/internal/config"
	"ssl-center/internal/crypto"
	"ssl-center/internal/db"
	"ssl-center/internal/deploy"
	"ssl-center/internal/model"
	"ssl-center/internal/notify"
)

// generateTestCertResource creates a valid CA + leaf certificate bundle matching domains and validity.
func generateTestCertResource(t *testing.T, domains []string, notBefore, notAfter time.Time) *certificate.Resource {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test ACME Intermediate CA"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: domains[0]},
		DNSNames:     domains,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	issuerPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	fullchainPEM := append(append([]byte(nil), leafPEM...), issuerPEM...)
	privPEM := certcrypto.PEMEncode(leafKey)

	return &certificate.Resource{
		Domain:            domains[0],
		Certificate:       fullchainPEM,
		IssuerCertificate: issuerPEM,
		PrivateKey:        privPEM,
	}
}

// mockACMEServer simulates an ACME v2 directory, newNonce, and newAccount endpoints
// (supporting standard registration, EAB registration, and ResolveAccountByKey).
type mockACMEServer struct {
	srv            *httptest.Server
	mu             sync.Mutex
	accounts       map[string]string // key thumbprint -> accountURI
	eabSeen        []string
	nextAccountNum int
	nonceCounter   int
	ari            bool
}

func newMockACMEServer(t *testing.T) *mockACMEServer {
	t.Helper()
	m := &mockACMEServer{
		accounts: make(map[string]string),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/directory", m.handleDirectory)
	mux.HandleFunc("/renewal/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || !strings.Contains(r.URL.Path, ".") {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "3600")
		json.NewEncoder(w).Encode(map[string]any{"suggestedWindow": map[string]any{"start": time.Now().Add(10 * 24 * time.Hour), "end": time.Now().Add(11 * 24 * time.Hour)}})
	})
	mux.HandleFunc("/new-nonce", m.handleNonce)
	mux.HandleFunc("/new-account", m.handleNewAccount)
	mux.HandleFunc("/account/", m.handleAccount)
	m.srv = httptest.NewTLSServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockACMEServer) URL() string {
	return m.srv.URL + "/directory"
}

func (m *mockACMEServer) nextNonce() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nonceCounter++
	return fmt.Sprintf("nonce-%d", m.nonceCounter)
}

func (m *mockACMEServer) handleDirectory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	m.mu.Lock()
	defer m.mu.Unlock()
	endpoint := ""
	if m.ari {
		endpoint = m.srv.URL + "/renewal"
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"renewalInfo": endpoint,
		"newNonce":    m.srv.URL + "/new-nonce",
		"newAccount":  m.srv.URL + "/new-account",
		"newOrder":    m.srv.URL + "/new-order",
		"meta": map[string]any{
			"termsOfService": m.srv.URL + "/tos",
		},
	})
}

func (m *mockACMEServer) handleNonce(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", m.nextNonce())
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (m *mockACMEServer) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
	}
	if err := json.Unmarshal(body, &jws); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	protBytes, err := base64.RawURLEncoding.DecodeString(jws.Protected)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var prot struct {
		JWK json.RawMessage `json:"jwk"`
	}
	_ = json.Unmarshal(protBytes, &prot)
	sum := sha256.Sum256(prot.JWK)
	thumb := hex.EncodeToString(sum[:])

	payBytes, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	var payload struct {
		OnlyReturnExisting     bool            `json:"onlyReturnExisting"`
		Contact                []string        `json:"contact"`
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	}
	_ = json.Unmarshal(payBytes, &payload)

	w.Header().Set("Replay-Nonce", m.nextNonce())
	w.Header().Set("Content-Type", "application/json")

	m.mu.Lock()
	defer m.mu.Unlock()

	if payload.OnlyReturnExisting {
		uri, ok := m.accounts[thumb]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "urn:ietf:params:acme:error:accountDoesNotExist",
				"detail": "Account does not exist",
				"status": 400,
			})
			return
		}
		w.Header().Set("Location", uri)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":  "valid",
			"contact": payload.Contact,
		})
		return
	}

	if len(payload.ExternalAccountBinding) > 0 {
		var eabJWS struct {
			Protected string `json:"protected"`
		}
		if json.Unmarshal(payload.ExternalAccountBinding, &eabJWS) == nil && eabJWS.Protected != "" {
			if dec, err := base64.RawURLEncoding.DecodeString(eabJWS.Protected); err == nil {
				m.eabSeen = append(m.eabSeen, string(dec))
			}
		} else {
			m.eabSeen = append(m.eabSeen, string(bytes.TrimSpace(payload.ExternalAccountBinding)))
		}
	}

	uri, ok := m.accounts[thumb]
	if !ok {
		m.nextAccountNum++
		uri = fmt.Sprintf("%s/account/%d", m.srv.URL, m.nextAccountNum)
		m.accounts[thumb] = uri
	}
	w.Header().Set("Location", uri)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":  "valid",
		"contact": payload.Contact,
	})
}

func (m *mockACMEServer) handleAccount(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", m.nextNonce())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "valid",
	})
}

type mockTransport struct {
	mu sync.Mutex

	files           map[string][]byte
	atomicWrites    []string
	inPlaceWrites   []string
	removedFiles    []string
	execCmds        []string
	stdinExecCmds   []string
	stdinExecInputs []string

	execHandler      func(cmd string) (*model.ExecResult, error)
	stdinExecHandler func(cmd string, stdin []byte) (*model.ExecResult, error)

	// Optional real directory backing for inode preservation tests
	realRoot string
}

func newMockTransport() *mockTransport {
	return &mockTransport{
		files: make(map[string][]byte),
	}
}

func (m *mockTransport) TestConnection(ctx context.Context, host *model.Host) (*model.HostTestResult, error) {
	return &model.HostTestResult{SSHOK: true, DockerOK: true, CaddyRunning: true}, nil
}

func (m *mockTransport) ReadFile(ctx context.Context, host *model.Host, p string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.realRoot != "" {
		return os.ReadFile(filepath.Join(m.realRoot, strings.TrimPrefix(p, "/")))
	}
	data, ok := m.files[p]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), data...), nil
}

func (m *mockTransport) WriteFileAtomic(ctx context.Context, host *model.Host, p string, data []byte, mode uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.atomicWrites = append(m.atomicWrites, p)
	if m.realRoot != "" {
		full := filepath.Join(m.realRoot, strings.TrimPrefix(p, "/"))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		tmp := full + ".tmp"
		if err := os.WriteFile(tmp, data, os.FileMode(mode)); err != nil {
			return err
		}
		return os.Rename(tmp, full)
	}
	m.files[p] = append([]byte(nil), data...)
	return nil
}

func (m *mockTransport) WriteFileInPlace(ctx context.Context, host *model.Host, p string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inPlaceWrites = append(m.inPlaceWrites, p)
	if m.realRoot != "" {
		full := filepath.Join(m.realRoot, strings.TrimPrefix(p, "/"))
		f, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		_, wErr := f.Write(data)
		cErr := f.Close()
		if wErr != nil {
			return wErr
		}
		return cErr
	}
	m.files[p] = append([]byte(nil), data...)
	return nil
}

func (m *mockTransport) RemoveFile(ctx context.Context, host *model.Host, p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removedFiles = append(m.removedFiles, p)
	if m.realRoot != "" {
		return os.Remove(filepath.Join(m.realRoot, strings.TrimPrefix(p, "/")))
	}
	delete(m.files, p)
	return nil
}

func (m *mockTransport) Exec(ctx context.Context, host *model.Host, cmd string) (*model.ExecResult, error) {
	m.mu.Lock()
	m.execCmds = append(m.execCmds, cmd)
	h := m.execHandler
	m.mu.Unlock()
	if h != nil {
		return h(cmd)
	}
	return &model.ExecResult{ExitCode: 0}, nil
}

func (m *mockTransport) ExecWithStdin(ctx context.Context, host *model.Host, cmd string, stdin []byte) (*model.ExecResult, error) {
	m.mu.Lock()
	m.stdinExecCmds = append(m.stdinExecCmds, cmd)
	m.stdinExecInputs = append(m.stdinExecInputs, string(stdin))
	h := m.stdinExecHandler
	m.mu.Unlock()
	if h != nil {
		return h(cmd, stdin)
	}
	return &model.ExecResult{ExitCode: 0, Stdout: string(stdin)}, nil
}

func (t *mockTransport) DiscoverCaddy(ctx context.Context, host *model.Host, name string) (*model.DiscoverCaddyResponse, error) {
	return &model.DiscoverCaddyResponse{}, nil
}
func TestCertificateLifecycleAndRestore(t *testing.T) {
	dataDir := t.TempDir()
	cfg := &config.Config{
		DataDir:         dataDir,
		ListenAddr:      "127.0.0.1:0",
		InitForceChange: true,
		CookieSecure:    config.CookieSecureAuto,
		TrustProxy:      false,
		LogLevel:        "info",
		TZ:              "UTC",
	}
	if err := cfg.EnsureDataDirs(); err != nil {
		t.Fatalf("EnsureDataDirs: %v", err)
	}

	key, created, err := crypto.LoadOrCreateMasterKey(cfg.MasterKeyPath())
	if err != nil || !created {
		t.Fatalf("LoadOrCreateMasterKey: created=%v err=%v", created, err)
	}
	cipher, err := crypto.NewCipher(key)
	crypto.ZeroBytes(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	redactor := crypto.NewSecretRedactor()

	database, err := db.Open(cfg.DBPath())
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	database.AttachCipher(cipher)

	authSvc := auth.NewService(database, cfg, nil)
	ctx := context.Background()
	genPass, err := authSvc.BootstrapAdmin(ctx)
	if err != nil || genPass == "" {
		t.Fatalf("BootstrapAdmin failed: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	maint := NewMaintenanceCoordinator()
	broker := NewCertJobBroker()
	notifier := notify.NewWebhookNotifier(database, cipher, redactor)
	transport := newMockTransport()
	transport.files["/opt/caddy/Caddyfile"] = []byte("example.test {\n respond 200\n}\n")
	transport.execHandler = func(cmd string) (*model.ExecResult, error) {
		if strings.Contains(cmd, "json .Mounts") {
			return &model.ExecResult{Stdout: `[{"Type":"bind","Source":"/opt/caddy","Destination":"/etc/caddy","RW":true}]`}, nil
		}
		if strings.Contains(cmd, "docker inspect") {
			return &model.ExecResult{Stdout: `{"State":{"Status":"running","Running":true}}`}, nil
		}
		return &model.ExecResult{Stdout: "ok"}, nil
	}
	transport.stdinExecHandler = func(cmd string, data []byte) (*model.ExecResult, error) {
		return &model.ExecResult{Stdout: string(data)}, nil
	}
	mockACME := newMockACMEServer(t)
	hookSeen := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hook" {
			select {
			case hookSeen <- struct{}{}:
			default:
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/zones" {
			io.WriteString(w, `{"success":true,"result":[{"id":"z1","name":"example.test"}],"result_info":{"total_pages":1}}`)
		} else {
			io.WriteString(w, "{}")
		}
	}))
	defer srv.Close()
	deployEngine := deploy.NewEngine(database, transport, notifier, redactor, logger)
	caSvc := acme.NewCAService(database, cipher, redactor, acme.WithCAHTTPClient(mockACME.srv.Client()), acme.WithCADirectoryOverride("letsencrypt", "staging", mockACME.URL()))
	dnsSvc := acme.NewDNSService(database, cipher, redactor, acme.WithCloudflareBaseURL(srv.URL), acme.WithDNSHTTPClient(srv.Client()))
	entered := make(chan struct{})
	release := make(chan struct{})
	resource := generateTestCertResource(t, []string{"example.test"}, time.Now().Add(-time.Hour), time.Now().Add(89*24*time.Hour))
	issuer := acme.NewIssuer(database, cfg, caSvc, dnsSvc, redactor, broker, deployEngine, notifier, acme.WithACMEOrderFunc(func(context.Context, *model.CAAccount, *acme.ACMEUser, []string, certcrypto.KeyType, *acme.ObservableDNSProvider, *acme.StageTracker) (*certificate.Resource, error) {
		close(entered)
		<-release
		return resource, nil
	}))
	scheduler := acme.NewScheduler(database, cfg, issuer, notifier, maint)
	caddyMgr := caddy.NewManager(database, transport, notifier, redactor)
	backupSvc := backup.NewService(cfg, database, cipher, redactor, maint, scheduler)

	router := NewRouter(RouterDeps{
		Config:       cfg,
		DB:           database,
		Cipher:       cipher,
		Redactor:     redactor,
		Logger:       logger,
		Auth:         authSvc,
		Maint:        maint,
		Broker:       broker,
		Notifier:     notifier,
		Transport:    transport,
		DeployEngine: deployEngine,
		CAService:    caSvc,
		DNSService:   dnsSvc,
		Issuer:       issuer,
		Scheduler:    scheduler,
		CaddyManager: caddyMgr,
		BackupSvc:    backupSvc,
	})

	// Public health endpoint
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health status=%d, want 200", rec.Code)
	}

	// Login with generated initial password
	rec = httptest.NewRecorder()
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewBufferString(fmt.Sprintf(`{"password":%q}`, genPass)))
	loginReq.RemoteAddr = "127.0.0.1:43210"
	router.ServeHTTP(rec, loginReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", rec.Code, rec.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("missing session cookie after login")
	}
	var loginResp model.AuthMeResponse
	mustDecodeData(t, rec.Body.Bytes(), &loginResp)
	if !loginResp.MustChangePassword || loginResp.CSRFToken == "" {
		t.Fatal("expected initial password change and CSRF token")
	}

	doAuth := func(method, path, body string, withCSRF bool) *httptest.ResponseRecorder {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = bytes.NewBufferString(body)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.RemoteAddr = "127.0.0.1:43210"
		req.AddCookie(sessionCookie)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if withCSRF {
			req.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
		}
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		return rr
	}

	// Dashboard blocked by 403 PASSWORD_CHANGE_REQUIRED before changing password
	rec = doAuth(http.MethodGet, "/api/v1/dashboard", "", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("dashboard before pwd change = %d, want 403", rec.Code)
	}
	if env := decodeEnvelope(t, rec.Body.Bytes()); env.Error == nil || env.Error.Code != CodePasswordChangeRequired {
		t.Fatalf("expected PASSWORD_CHANGE_REQUIRED, got %+v", env.Error)
	}

	if rec := doAuth(http.MethodGet, "/api/v1/hosts", "", false); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "host_key_fingerprint") {
		t.Fatal("host prefetch must respect a required password change")
	}

	// Change password requires CSRF, then succeeds
	rec = doAuth(http.MethodPost, "/api/v1/auth/change-password", fmt.Sprintf(`{"current_password":%q,"new_password":"NewStrongPassword1!"}`, genPass), false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("change-password without CSRF = %d, want 403", rec.Code)
	}
	rec = doAuth(http.MethodPost, "/api/v1/auth/change-password", fmt.Sprintf(`{"current_password":%q,"new_password":"NewStrongPassword1!"}`, genPass), true)
	if rec.Code != http.StatusOK {
		t.Fatalf("change-password = %d, body=%s", rec.Code, rec.Body.String())
	}

	// Dashboard works after password change
	rec = doAuth(http.MethodGet, "/api/v1/dashboard", "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard after pwd change = %d, body=%s", rec.Code, rec.Body.String())
	}

	seen := map[string]bool{"GET /api/v1/health": true, "POST /api/v1/auth/login": true, "POST /api/v1/auth/change-password": true}
	t.Log("ROUTE GET /health 200")
	t.Log("ROUTE POST /auth/login 200")
	t.Log("ROUTE POST /auth/change-password 200")
	call := func(m, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		rr := doAuth(m, "/api/v1"+path, body, true)
		if rr.Code < 200 || rr.Code >= 300 {
			t.Fatalf("unexpected %s %s = %d %.150s", m, path, rr.Code, rr.Body.String())
		}
		if strings.HasPrefix(rr.Header().Get("Content-Type"), "application/json") {
			var obj struct {
				Ok bool `json:"ok"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &obj); err != nil || !obj.Ok {
				t.Fatal("bad response envelope", path)
			}
		}
		endpoint, _, _ := strings.Cut(path, "?")
		seen[m+" /api/v1"+endpoint] = true
		t.Logf("ROUTE %s %s %d", m, path, rr.Code)
		return rr
	}
	get := func(p string) *httptest.ResponseRecorder { return call("GET", p, "") }
	post := func(p, b string) *httptest.ResponseRecorder { return call("POST", p, b) }
	put := func(p, b string) { call("PUT", p, b) }
	del := func(p string) { call("DELETE", p, "") }
	get("/auth/me")
	get("/ready")
	get("/dashboard")
	post("/ca-accounts", `{"name":"Test","provider":"letsencrypt","environment":"staging","email":"ops@example.test","is_default":true}`)
	get("/ca-accounts")
	put("/ca-accounts/1", `{"name":"Test2"}`)
	post("/ca-accounts/1/default", "{}")
	if !strings.Contains(post("/ca-accounts/1/export-key", "{}").Body.String(), "PRIVATE KEY") {
		t.Fatal("no exported test key")
	}
	dns := `{"name":"FakeDNS","provider":"cloudflare","api_token":"fake-token-value-review"}`
	post("/dns-credentials", dns)
	get("/dns-credentials")
	put("/dns-credentials/1", `{"name":"TestDNS"}`)
	post("/dns-credentials/test", dns)
	post("/dns-credentials/1/test", "{}")
	if !strings.Contains(get("/dns-credentials/1/zones?domain=example.test").Body.String(), "example.test") {
		t.Fatal("bad zone")
	}
	post("/hosts", `{"name":"example","mode":"ssh","host":"host.example.test","port":22,"username":"root","auth_type":"password","ssh_password":"fixture-password"}`)
	get("/hosts")
	get("/hosts/2")
	put("/hosts/2", `{"name":"example2"}`)
	post("/hosts/probe", `{"host_id":2}`)
	post("/hosts/2/test", "{}")
	post("/hosts/2/refresh-status", "{}")
	post("/hosts/2/discover-caddy", "{}")
	post("/hosts/2/reset-host-key", "{}")
	post("/certificates", `{"name":"Example","domain":"example.test","sans":["www.example.test"],"ca_account_id":1,"dns_credential_id":1,"auto_renew":false}`)
	get("/certificates")
	get("/certificates/1")
	put("/certificates/1", `{"name":"New example"}`)
	post("/certificates/1/deployments", `{"host_id":1,"template":"local_dir","fullchain_path":"/mock/cert","privkey_path":"/mock/key","reload_mode":"none","tls_verify_enabled":false}`)
	get("/hosts/1/deployments")
	get("/certificates/1/deployments")
	put("/deployments/1", `{"name":"New deploy"}`)
	post("/certificates/1/issue", "{}")
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("order was not started")
	}
	put("/certificates/1", `{"name":"User changed during order","renew_before_days":23}`)
	var during model.CertificateDTO
	mustDecodeData(t, get("/certificates/1").Body.Bytes(), &during)
	close(release)
	issuer.Wait()
	var after model.CertificateDTO
	mustDecodeData(t, get("/certificates/1").Body.Bytes(), &after)
	if after.Name != "User changed during order" || after.RenewBeforeDays != 23 || after.AutoRenew {
		t.Errorf("editing during issuance lost an update: %q %d", after.Name, after.RenewBeforeDays)
	}
	post("/certificates", `{"domain":"other.example.test","ca_account_id":1,"dns_credential_id":1,"auto_renew":false}`)
	if got := doAuth("PUT", "/api/v1/certificates/1", `{"domain":"other.example.test"}`, true); got.Code != 409 {
		t.Errorf("domain conflict status %d", got.Code)
	}
	del("/certificates/2")
	var advice acme.RenewalAdvice
	mustDecodeData(t, get("/certificates/1/renewal-info").Body.Bytes(), &advice)
	if advice.Status != "unsupported" {
		t.Fatalf("unsupported CA status %s", advice.Status)
	}
	mockACME.mu.Lock()
	mockACME.ari = true
	mockACME.mu.Unlock()
	mustDecodeData(t, get("/certificates/1/renewal-info").Body.Bytes(), &advice)
	if advice.Status != "available" || advice.RetrySeconds != 3600 || advice.Start == nil || advice.End == nil || !advice.Start.Before(*advice.End) || advice.Fingerprint != after.FingerprintSHA256 {
		t.Fatalf("bad renewal window: %+v", advice)
	}
	get("/certificates/1/jobs")
	var job model.CertJobDTO
	mustDecodeData(t, get("/cert-jobs/1").Body.Bytes(), &job)
	if job.Status != "success" {
		t.Fatal("job", job.Status, job.ErrorMessage)
	}
	var summary []model.CertJobDTO
	mustDecodeData(t, get("/certificates/1/jobs?summary=1").Body.Bytes(), &summary)
	if len(summary) != 1 || summary[0].Logs != "" || len(summary[0].Stages) > 0 {
		t.Fatal("job list returned details")
	}
	var tail model.CertJobDTO
	mustDecodeData(t, get("/cert-jobs/1?tail=1&offset=1").Body.Bytes(), &tail)
	if tail.LogOffset < 1 || tail.LogOffset > len(job.Logs) || tail.Logs != job.Logs[tail.LogOffset:] {
		t.Fatal("job cursor mismatch")
	}
	if got := get("/cert-jobs/1?download=1&offset=3"); got.Body.String() != job.Logs || !strings.HasPrefix(got.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatal("incomplete log download")
	}
	if !strings.Contains(get("/cert-jobs/1/stream").Body.String(), "event: done") {
		t.Fatal("no terminal event")
	}
	if !strings.Contains(post("/certificates/1/pem", "{}").Body.String(), "BEGIN CERTIFICATE") {
		t.Fatal("missing PEM")
	}
	if !strings.HasPrefix(get("/certificates/1/bundle.zip").Body.String(), "PK") {
		t.Fatal("missing ZIP")
	}
	var log model.DeployLog
	mustDecodeData(t, post("/deployments/1/push", "{}").Body.Bytes(), &log)
	if log.Status != "success" {
		t.Fatal("manual deploy failed")
	}
	get("/deployments/1/logs")
	get("/deployments/1/logs?summary=1")
	get(fmt.Sprintf("/deployments/1/logs/%d", log.ID))
	get("/settings/storage")
	get("/settings/paths")
	files := []map[string]any{}
	for _, p := range []string{"/mock/cert", "/mock/key"} {
		prev, err := transport.ReadFile(ctx, nil, p)
		if err != nil || len(prev) == 0 {
			t.Fatalf("missing target %s: %v", p, err)
		}
		files = append(files, map[string]any{"Path": p, "Exists": true, "Previous": prev})
	}
	journal, err := json.Marshal(map[string]any{"HostID": 1, "DeploymentID": 1, "Files": files})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetRecovery(ctx, 1, string(journal)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/deployments/1", "/certificates/1"} {
		if got := doAuth("DELETE", "/api/v1"+path, "", true); got.Code != 409 {
			t.Fatalf("expected pending recovery to block deletion of %s, got %d", path, got.Code)
		}
	}
	post("/deployments/1/recover", "{}")
	if err := database.CheckRecovery(ctx, 1, 1); err != nil {
		t.Fatal(err)
	}
	cf := "/hosts/2/caddy/"
	var current model.CaddyfileResponse
	mustDecodeData(t, get(cf+"caddyfile").Body.Bytes(), &current)
	newCfg := fmt.Sprintf(`{"content":"example.test {\n respond 201\n}\n","expected_sha256":"%s"}`, current.SHA256)
	post(cf+"format", newCfg)
	post(cf+"validate", newCfg)
	put(cf+"caddyfile", newCfg)
	post(cf+"reload", "{}")
	get(cf + "snapshots")
	get(cf + "snapshots?summary=1")
	get(cf + "snapshots/1/diff")
	if got := doAuth("POST", "/api/v1"+cf+"snapshots/1/rollback?expected_sha256=obsolete", "{}", true); got.Code != 409 {
		t.Fatalf("rollback did not check revision: %d", got.Code)
	}
	post(cf+"snapshots/1/rollback", "{}")
	get(cf + "container")
	post("/webhooks", fmt.Sprintf(`{"name":"Test","url":"%s/hook","events":["cert.deployed"],"enabled":true}`, srv.URL))
	var hooks []model.WebhookDTO
	mustDecodeData(t, get("/webhooks").Body.Bytes(), &hooks)
	if len(hooks) != 1 || strings.Contains(hooks[0].URL, "/hook") || !strings.HasPrefix(hooks[0].URL, srv.URL) {
		t.Fatal("webhook URL not masked")
	}
	put("/webhooks/1", fmt.Sprintf(`{"name":"NewTest","url":%q}`, hooks[0].URL))
	post("/webhooks/1/test", "{}")
	select {
	case <-hookSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("editing a masked webhook changed its destination")
	}
	get("/webhooks/deliveries?failed=1")
	get("/settings")
	put("/settings", `{"inspect_time":"04:22","log_max_rows":900}`)
	post("/settings/prune-logs", "{}")
	arc := post("/backup/export", "{}").Body.Bytes()
	del("/webhooks/1")
	del("/deployments/1")
	del("/certificates/1")
	del("/hosts/2")
	del("/dns-credentials/1")
	del("/ca-accounts/1")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "test.tar.gz")
	fw.Write(arc)
	mw.Close()
	req := httptest.NewRequest("POST", "/api/v1/backup/restore", &buf)
	req.AddCookie(sessionCookie)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-CSRF-Token", loginResp.CSRFToken)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("restore %d %.120s", rec.Code, rec.Body.String())
	}
	seen["POST /api/v1/backup/restore"] = true
	t.Log("ROUTE POST /backup/restore 200")
	if doAuth("GET", "/api/v1/auth/me", "", false).Code != 401 {
		t.Fatal("old session survived")
	}
	rr := post("/auth/login", `{"password":"NewStrongPassword1!"}`)
	sessionCookie = rr.Result().Cookies()[0]
	mustDecodeData(t, rr.Body.Bytes(), &loginResp)
	if !strings.Contains(get("/certificates").Body.String(), "example.test") {
		t.Fatal("restore missing cert")
	}
	post("/auth/logout", "{}")

	// Verify coverage against chi itself. Alternate IDs, query options and
	// duplicate calls do not inflate coverage.
	routes := router.(chi.Routes)
	covered := map[string]bool{}
	for key := range seen {
		method, path, _ := strings.Cut(key, " ")
		route := chi.NewRouteContext()
		if !routes.Match(route, method, path) {
			t.Fatal("route not matched", key)
		}
		covered[method+" "+strings.TrimRight(route.RoutePattern(), "/")] = true
	}
	count := 0
	if err := chi.Walk(routes, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if !strings.HasPrefix(route, "/api/v1/") {
			return nil
		}
		count++
		key := method + " " + strings.TrimRight(route, "/")
		if !covered[key] {
			t.Errorf("missing successful request for %s", key)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("no API routes discovered")
	}
	t.Logf("Covered %d of %d registered API routes", len(covered), count)
}
