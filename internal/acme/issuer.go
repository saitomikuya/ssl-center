package acme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"

	"ssl-center/internal/artifacts"
	"ssl-center/internal/config"
	appcrypto "ssl-center/internal/crypto"
	"ssl-center/internal/db"
	"ssl-center/internal/model"
)

// DefaultRetryBackoffs defines the 3-step failure backoff schedule: 15m -> 1h -> 6h.
var DefaultRetryBackoffs = []time.Duration{
	15 * time.Minute,
	1 * time.Hour,
	6 * time.Hour,
}

var ErrIssuanceInProgress = errors.New("certificate issuance already in progress")

// ACMEOrderFunc executes the ACME certificate order given a CA account, ACME user,
// ordered SAN list, key type, observable DNS provider, and stage tracker.
type ACMEOrderFunc func(
	ctx context.Context,
	ca *model.CAAccount,
	user *ACMEUser,
	domains []string,
	keyType certcrypto.KeyType,
	obsProvider *ObservableDNSProvider,
	tracker *StageTracker,
) (*certificate.Resource, error)

// IssuerOption configures optional behavior on Issuer.
type IssuerOption func(*Issuer)

// WithACMEOrderFunc injects a custom ACME order runner (used in unit tests).
func WithACMEOrderFunc(fn ACMEOrderFunc) IssuerOption {
	return func(i *Issuer) {
		if fn != nil {
			i.orderFn = fn
		}
	}
}

// WithPropagationConfig overrides DNS propagation check settings (e.g. resolvers/timeouts in tests).
func WithPropagationConfig(cfg PropagationConfig) IssuerOption {
	return func(i *Issuer) {
		i.propCfg = cfg
	}
}

// WithIssuerHTTPClient injects a custom HTTP client for ACME orders.
func WithIssuerHTTPClient(client *http.Client) IssuerOption {
	return func(i *Issuer) {
		if client != nil {
			i.httpClient = client
		}
	}
}

// WithRetryBackoffs overrides the retry backoff schedule (defaults to 15m -> 1h -> 6h).
func WithRetryBackoffs(backoffs []time.Duration) IssuerOption {
	return func(i *Issuer) {
		if len(backoffs) > 0 {
			i.backoffs = append([]time.Duration(nil), backoffs...)
		}
	}
}

// WithIssuerClock overrides the clock used for timestamps and retry scheduling.
func WithIssuerClock(clk model.Clock) IssuerOption {
	return func(i *Issuer) {
		if clk != nil {
			i.clock = clk
		}
	}
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now().UTC() }

// Issuer orchestrates single-flight ACME certificate issuance, 6-stage observability,
// atomic PEM persistence, and deployment fanout.
type Issuer struct {
	db            *db.DB
	cfg           *config.Config
	caSvc         *CAService
	dnsSvc        *DNSService
	redactor      *appcrypto.SecretRedactor
	broker        model.CertJobBroker
	deployTrigger model.DeployTrigger
	notifier      model.Notifier
	propCfg       PropagationConfig
	httpClient    *http.Client
	orderFn       ACMEOrderFunc
	backoffs      []time.Duration
	clock         model.Clock

	root    context.Context
	cancel  context.CancelFunc
	workers chan struct{}
	wg      sync.WaitGroup
}

// NewIssuer constructs an Issuer.
func NewIssuer(
	database *db.DB,
	cfg *config.Config,
	caSvc *CAService,
	dnsSvc *DNSService,
	redactor *appcrypto.SecretRedactor,
	broker model.CertJobBroker,
	deployTrigger model.DeployTrigger,
	notifier model.Notifier,
	opts ...IssuerOption,
) *Issuer {
	initializeDNS()
	iss := &Issuer{
		db:            database,
		cfg:           cfg,
		caSvc:         caSvc,
		dnsSvc:        dnsSvc,
		redactor:      redactor,
		broker:        broker,
		deployTrigger: deployTrigger,
		notifier:      notifier,
		propCfg: PropagationConfig{
			RecursiveResolvers: DefaultRecursiveResolvers,
			Timeout:            120 * time.Second,
			Interval:           3 * time.Second,
			CheckAuthoritative: true,
		},
		httpClient: &http.Client{Timeout: 60 * time.Second},
		backoffs:   append([]time.Duration(nil), DefaultRetryBackoffs...),
		clock:      realClock{},
		workers:    make(chan struct{}, 4),
	}
	iss.root, iss.cancel = context.WithCancel(context.Background())
	iss.orderFn = iss.obtainWithLego
	for _, opt := range opts {
		if opt != nil {
			opt(iss)
		}
	}
	return iss
}

// StartIssueAsync creates a CertJob immediately and executes issuance in a background goroutine.
// Enforces a single-flight lock per certID.
func (i *Issuer) StartIssueAsync(ctx context.Context, certID int64, triggerType string) (*model.CertJob, error) {
	if !i.db.Traffic.TryRLock() {
		return nil, db.ErrBusy
	}
	release, err := i.db.Operations.Acquire(ctx, "certificate", certID, false)
	if err != nil {
		i.db.Traffic.RUnlock()
		return nil, ErrIssuanceInProgress
	}
	done := func() { release(); i.db.Traffic.RUnlock() }
	select {
	case i.workers <- struct{}{}:
	default:
		done()
		return nil, db.ErrBusy
	}
	job, err := i.createInitialJob(ctx, certID, triggerType)
	if err != nil {
		<-i.workers
		done()
		return nil, err
	}
	initial := *job
	i.wg.Add(1)
	go func() {
		defer i.wg.Done()
		defer done()
		defer func() { <-i.workers }()
		i.executeJob(i.root, certID, job)
	}()
	return &initial, nil
}

func (i *Issuer) IssueSync(ctx context.Context, certID int64, triggerType string) (*model.CertJob, error) {
	release, err := i.db.Operations.Acquire(ctx, "certificate", certID, false)
	if err != nil {
		return nil, ErrIssuanceInProgress
	}
	defer release()
	select {
	case i.workers <- struct{}{}:
		defer func() { <-i.workers }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	job, err := i.createInitialJob(ctx, certID, triggerType)
	if err != nil {
		return nil, err
	}
	i.executeJob(ctx, certID, job)
	return i.db.GetCertJob(context.Background(), job.ID)
}

func (i *Issuer) Stop() { i.cancel() }
func (i *Issuer) Wait() { i.wg.Wait() }

func (i *Issuer) createInitialJob(ctx context.Context, certID int64, triggerType string) (*model.CertJob, error) {
	cert, err := i.db.GetCertificate(ctx, certID)
	if err != nil {
		return nil, err
	}
	if triggerType == model.TriggerSchedule || triggerType == model.TriggerRetry {
		if !cert.AutoRenew || cert.NeedsReview {
			return nil, db.ErrConflict
		}
		now := i.clock.Now()
		if cert.NextRetryAt != nil && cert.NextRetryAt.After(now) {
			return nil, db.ErrConflict
		}
		if triggerType == model.TriggerRetry && cert.NextRetryAt == nil {
			return nil, db.ErrConflict
		}
		if triggerType == model.TriggerSchedule {
			settings, err := i.db.GetSettingsDTO(ctx)
			if err != nil {
				return nil, err
			}
			if !RenewalDue(cert, settings.RenewBeforeDays, now) {
				return nil, db.ErrConflict
			}
		}
	}
	if triggerType == "" {
		triggerType = model.TriggerManual
	}
	job := &model.CertJob{
		CertificateID: certID,
		TriggerType:   triggerType,
		Status:        model.JobStatusRunning,
		CurrentStage:  model.StageCreateOrder,
		StagesJSON:    "[]",
		StartedAt:     i.clock.Now(),
	}
	if _, err := i.db.CreateCertJob(ctx, job); err != nil {
		return nil, err
	}
	return job, nil
}

func (i *Issuer) executeJob(ctx context.Context, certID int64, job *model.CertJob) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	tracker := NewStageTracker(i.db, i.broker, i.redactor, job)

	cert, err := i.db.GetCertificate(ctx, certID)
	if err != nil {
		tracker.Fail(fmt.Sprintf("load certificate: %v", err))
		return
	}

	prevStatus := cert.Status
	cert.Status = model.CertStatusIssuing
	if job.TriggerType == model.TriggerSchedule && cert.NextRetryAt == nil && cert.RetryCount >= len(i.backoffs) {
		cert.RetryCount = 0
	}
	if err := i.db.UpdateCertificateResult(ctx, cert); err != nil {
		tracker.Fail("无法标记签发任务，未提交订单")
		return
	}
	previous := *cert

	failJob := func(err error) {
		errMsg := err.Error()
		if i.redactor != nil {
			errMsg = i.redactor.Redact(errMsg)
		}
		tracker.Logf("Issuance failed: %s", errMsg)
		tracker.Fail(errMsg)
		if ctx.Err() != nil {
			previous.NeedsReview = true
		}
		i.recordFailure(context.Background(), &previous, prevStatus, job.TriggerType, errMsg)
	}

	domains, err := buildDomainList(cert)
	if err != nil {
		failJob(err)
		return
	}
	keyType, err := KeyTypeToLego(cert.KeyType)
	if err != nil {
		failJob(err)
		return
	}

	tracker.Logf("Starting ACME order for %s (SANs: %s, key_type: %s, trigger: %s)",
		cert.Domain, strings.Join(domains, ", "), cert.KeyType, job.TriggerType)

	ca, user, err := i.caSvc.LoadACMEUser(ctx, cert.CAAccountID)
	if err != nil {
		failJob(fmt.Errorf("load CA account: %w", err))
		return
	}

	dnsProvider, err := i.dnsSvc.BuildProvider(ctx, cert.DNSCredentialID, cert.ZoneOverride)
	if err != nil {
		failJob(fmt.Errorf("build DNS provider: %w", err))
		return
	}

	unlockZone, err := i.reserveZones(ctx, domains, cert.ZoneOverride)
	if err != nil {
		failJob(err)
		return
	}
	obsProvider := NewObservableDNSProvider(dnsProvider, tracker, i.propCfg)
	obsProvider.ctx = ctx
	res, err := i.orderFn(ctx, ca, user, domains, keyType, obsProvider, tracker)
	unlockZone()
	if err != nil {
		failJob(fmt.Errorf("ACME order failed: %w", err))
		return
	}
	if res == nil || len(res.Certificate) == 0 || len(res.PrivateKey) == 0 {
		failJob(errors.New("ACME returned empty certificate or private key"))
		return
	}

	// Stage 5: Save certificate artifacts atomically.
	tracker.EnterStage(model.StageSaveCert, "Persisting certificate PEM artifacts")
	i.db.Artifacts.Lock()
	locked := true
	defer func() {
		if locked {
			i.db.Artifacts.Unlock()
		}
	}()
	certRoot := i.cfg.CertDir(cert.ID)
	if err := os.MkdirAll(certRoot, 0700); err != nil {
		failJob(err)
		return
	}
	certDir, err := os.MkdirTemp(certRoot, "v-")
	if err != nil {
		failJob(err)
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(certDir)
		}
	}()
	meta, err := saveCertificateFiles(certDir, res)
	if err == nil {
		err = artifacts.Finalize(certDir)
	}
	if err != nil {
		failJob(fmt.Errorf("save certificate files: %w", err))
		return
	}
	tracker.Logf("Saved certificate files to %s (fingerprint=%s, not_after=%s)",
		certDir, meta.fingerprint, meta.notAfter.Format(time.RFC3339))

	now := i.clock.Now()
	warnDays := 7
	if settings, sErr := i.db.GetSettingsDTO(context.Background()); sErr == nil && settings.ExpiringWarnDays > 0 {
		warnDays = settings.ExpiringWarnDays
	}
	newStatus := model.CertStatusValid
	if meta.notAfter.Sub(now) <= time.Duration(warnDays)*24*time.Hour {
		newStatus = model.CertStatusExpiring
	}
	if meta.notAfter.Before(now) {
		newStatus = model.CertStatusExpired
	}

	issuedSANsJSON, _ := json.Marshal(meta.issuedSANs)
	cert.Status = newStatus
	cert.IssuerName = meta.issuerName
	cert.IssuedSANsJSON = string(issuedSANsJSON)
	cert.FingerprintSHA256 = meta.fingerprint
	cert.NotBefore = &meta.notBefore
	cert.NotAfter = &meta.notAfter
	cert.LastIssuedAt = &now
	cert.LastError = ""
	cert.RetryCount = 0
	cert.NextRetryAt = nil
	cert.LastExpiringNotifiedAt = nil
	cert.CertDir = certDir

	cert.NeedsReview = false
	if err := i.db.UpdateCertificateResult(context.Background(), cert); err != nil {
		failJob(fmt.Errorf("update certificate metadata: %w", err))
		return
	}
	committed = true
	if err := artifacts.Collect(i.cfg, cert); err != nil {
		i.recordAudit(context.Background(), "cert.cleanup_failed", model.AuditLevelWarn, cert.ID, cert.Domain, "旧版文件清理失败，将在下次启动时重试")
	}
	i.db.Artifacts.Unlock()
	locked = false
	tracker.CompleteStage(model.StageSaveCert, "Certificate artifacts saved")

	// Stage 6: Trigger deployment fanout.
	tracker.EnterStage(model.StageTriggerDeploy, "Fanning out certificate to enabled deployments")
	if i.deployTrigger != nil {
		jobID := job.ID
		if err := i.deployTrigger.FanoutCertificate(ctx, cert.ID, model.TriggerAuto, &jobID); err != nil {
			msg := err.Error()
			if i.redactor != nil {
				msg = i.redactor.Redact(msg)
			}
			tracker.Logf("Deployment fanout completed with error: %s", msg)
			tracker.CompleteStage(model.StageTriggerDeploy, "Deployment fanout finished with warnings: "+msg)
		} else {
			tracker.Logf("Deployment fanout completed successfully")
			tracker.CompleteStage(model.StageTriggerDeploy, "Deployment fanout succeeded")
		}
	} else {
		tracker.Logf("No deploy trigger configured; skipping deployment fanout")
		tracker.CompleteStage(model.StageTriggerDeploy, "No deployment targets")
	}

	i.recordAudit(context.Background(), "cert.issued", model.AuditLevelInfo, cert.ID, cert.Domain,
		fmt.Sprintf("Issued certificate for %s (fingerprint %s)", cert.Domain, meta.fingerprint))
	tracker.Succeed()
}

func (i *Issuer) obtainWithLego(
	ctx context.Context,
	ca *model.CAAccount,
	user *ACMEUser,
	domains []string,
	keyType certcrypto.KeyType,
	obsProvider *ObservableDNSProvider,
	tracker *StageTracker,
) (*certificate.Resource, error) {
	cfg := lego.NewConfig(user)
	cfg.CADirURL = ca.DirectoryURL
	cfg.UserAgent = "ssl-center/1.0"
	cfg.Certificate.KeyType = keyType
	if i.httpClient != nil {
		client := *i.httpClient
		base := client.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		client.Transport = orderTransport{ctx: ctx, base: base}
		cfg.HTTPClient = &client
	}

	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("create lego client: %w", err)
	}

	opts := []dns01.ChallengeOption{

		dns01.WrapPreCheck(obsProvider.PreCheck),
	}
	// lego checks authoritative NS propagation by default; do not enable
	// RecursiveNSsPropagationRequirement() because it sends RD=0 queries to
	// recursive resolvers (rejected with SERVFAIL by 1.1.1.1), while
	// WaitDNSPropagation already performs RD=1 recursive quorum checks.
	if !obsProvider.propCfg.CheckAuthoritative {
		opts = append(opts, dns01.DisableAuthoritativeNssPropagationRequirement())
	}

	if err := client.Challenge.SetDNS01Provider(obsProvider, opts...); err != nil {
		return nil, fmt.Errorf("set DNS-01 provider: %w", err)
	}

	// Keep the order registered through lego's deferred TXT cleanup.
	if provider, ok := obsProvider.inner.(DNSProvider); ok {
		zones, err := provider.ListZones(ctx)
		if err != nil {
			return nil, fmt.Errorf("检查 DNS Zone: %w", err)
		}
		for _, domain := range domains {
			if _, err := MatchZone(domain, zones, ""); err != nil {
				// Delegated ACME challenges may live in another zone.
				name := dns01.GetChallengeInfo(strings.TrimPrefix(domain, "*."), "preflight").EffectiveFQDN
				if _, err := MatchZone(name, zones, ""); err != nil {
					return nil, fmt.Errorf("DNS 凭据无法管理 %s 的验证记录", domain)
				}
			}
		}
	}
	return client.Certificate.Obtain(certificate.ObtainRequest{Domains: domains, Bundle: true})
}

func (i *Issuer) recordFailure(ctx context.Context, cert *model.Certificate, prevStatus, triggerType, errMsg string) {
	now := i.clock.Now()
	cert.LastError = errMsg
	cert.Status = model.CertStatusError

	emitIssueFailed := false
	if triggerType == model.TriggerSchedule || triggerType == model.TriggerRetry {
		idx := cert.RetryCount
		if idx < len(i.backoffs) {
			next := now.Add(i.backoffs[idx])
			cert.RetryCount = idx + 1
			cert.NextRetryAt = &next
		} else {
			// All 3 retries (15m -> 1h -> 6h) exhausted; stop auto-retry and alert.
			cert.NextRetryAt = nil
			emitIssueFailed = true
		}
	} else {
		// Manual failure leaves auto-retry schedule cleared unless already valid? Keep NextRetryAt nil.
		if cert.NotAfter != nil && prevStatus != model.CertStatusPending {
			cert.Status = model.CertStatusError
		}
	}

	if cert.NeedsReview {
		cert.NextRetryAt = nil
	}
	if err := i.db.UpdateCertificateResult(ctx, cert); err != nil {
		_ = i.db.MarkCertificateReview(ctx, cert.ID, "签发状态写入失败，请核实订单")
	}

	i.recordAudit(ctx, "cert.issue_failed", model.AuditLevelError, cert.ID, cert.Domain,
		fmt.Sprintf("Certificate issuance failed for %s: %s", cert.Domain, errMsg))

	if emitIssueFailed && i.notifier != nil {
		_ = i.notifier.Emit(ctx, model.WebhookEvent{
			Event:   model.WebhookEventCertIssueFailed,
			Level:   model.AuditLevelError,
			Title:   fmt.Sprintf("Certificate issuance failed: %s", cert.Domain),
			Message: fmt.Sprintf("Certificate %s failed after %d retry attempts: %s", cert.Domain, len(i.backoffs), errMsg),
			Certificate: &model.WebhookCertRef{
				ID:     cert.ID,
				Domain: cert.Domain,
			},
			Error: errMsg,
			Metadata: map[string]any{
				"retry_count":  cert.RetryCount,
				"trigger_type": triggerType,
			},
		})
	}
}

func (i *Issuer) recordAudit(ctx context.Context, evtType, level string, certID int64, domain, msg string) {
	meta, _ := json.Marshal(map[string]any{"certificate_id": certID, "domain": domain})
	_, _ = i.db.CreateAuditEvent(ctx, &model.AuditEvent{
		EventType:  evtType,
		Level:      level,
		TargetType: "certificate",
		TargetID:   &certID,
		TargetName: domain,
		Message:    msg,
		MetaJSON:   string(meta),
	})
}

type parsedCertMeta struct {
	fingerprint string
	issuerName  string
	issuedSANs  []string
	notBefore   time.Time
	notAfter    time.Time
}

func saveCertificateFiles(certDir string, res *certificate.Resource) (*parsedCertMeta, error) {
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		return nil, fmt.Errorf("create cert dir %s: %w", certDir, err)
	}

	if _, err := artifacts.Validate(res.Certificate, res.PrivateKey, ""); err != nil {
		return nil, err
	}
	certs, err := certcrypto.ParsePEMBundle(res.Certificate)
	if err != nil {
		return nil, fmt.Errorf("parse issued certificate PEM bundle: %w", err)
	}
	leaf := certs[0]

	fp, err := model.ParseLeafFingerprintSHA256(res.Certificate)
	if err != nil {
		return nil, fmt.Errorf("compute leaf SHA-256 fingerprint: %w", err)
	}

	issuerPEM := res.IssuerCertificate
	if len(issuerPEM) == 0 && len(certs) > 1 {
		for _, c := range certs[1:] {
			issuerPEM = append(issuerPEM, certcrypto.PEMEncode(c)...)
		}
	}

	if err := writeFileAtomic(filepath.Join(certDir, "fullchain.pem"), res.Certificate, 0o644); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(certDir, "privkey.pem"), res.PrivateKey, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(certDir, "issuer.pem"), issuerPEM, 0o644); err != nil {
		return nil, err
	}

	issuerName := strings.TrimSpace(leaf.Issuer.CommonName)
	if issuerName == "" {
		issuerName = leaf.Issuer.String()
	}

	sans := make([]string, 0, len(leaf.DNSNames)+len(leaf.IPAddresses))
	seen := make(map[string]struct{})
	for _, d := range leaf.DNSNames {
		nd := model.NormalizeDomain(d)
		if nd != "" {
			if _, ok := seen[nd]; !ok {
				seen[nd] = struct{}{}
				sans = append(sans, nd)
			}
		}
	}
	for _, ip := range leaf.IPAddresses {
		s := ip.String()
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			sans = append(sans, s)
		}
	}

	return &parsedCertMeta{
		fingerprint: fp,
		issuerName:  issuerName,
		issuedSANs:  sans,
		notBefore:   leaf.NotBefore.UTC(),
		notAfter:    leaf.NotAfter.UTC(),
	}, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".cert-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file %s: %w", path, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file %s: %w", path, err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("chmod before rename %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %s: %w", path, err)
	}
	cleanup = false
	return nil
}

// CleanupCertDir removes on-disk certificate artifacts for cert when deleted or when primary domain changes.
func CleanupCertDir(cfg *config.Config, cert *model.Certificate) {
	if cert == nil {
		return
	}
	if cfg != nil && cert.ID > 0 {
		_ = artifacts.Remove(cfg, cert.ID)
	}
}

func buildDomainList(cert *model.Certificate) ([]string, error) {
	primary := model.NormalizeDomain(cert.Domain)
	if primary == "" {
		return nil, errors.New("certificate primary domain is empty")
	}
	domains := []string{primary}
	seen := map[string]struct{}{primary: {}}

	if strings.TrimSpace(cert.SANsJSON) != "" {
		var sans []string
		if err := json.Unmarshal([]byte(cert.SANsJSON), &sans); err == nil {
			for _, s := range sans {
				ns := model.NormalizeDomain(s)
				if ns == "" {
					continue
				}
				if _, exists := seen[ns]; !exists {
					seen[ns] = struct{}{}
					domains = append(domains, ns)
				}
			}
		}
	}
	return domains, nil
}
