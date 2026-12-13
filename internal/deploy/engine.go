package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	pathpkg "path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ssl-center/internal/artifacts"
	"ssl-center/internal/config"
	"ssl-center/internal/crypto"
	"ssl-center/internal/db"
	"ssl-center/internal/model"
)

// ErrCertificateNotIssued indicates a deployment cannot run because certificate files do not exist yet.
var ErrCertificateNotIssued = errors.New("certificate has not been issued yet")

// Engine implements model.DeployTrigger for concurrent fan-out and single-target push deployments.
type Engine struct {
	db         *db.DB
	transport  model.RemoteTransport
	notifier   model.Notifier
	redactor   *crypto.SecretRedactor
	logger     *slog.Logger
	httpClient *http.Client
	workers    chan struct{}
}

// NewEngine constructs a push deployment engine.
func NewEngine(database *db.DB, transport model.RemoteTransport, notifier model.Notifier, redactor *crypto.SecretRedactor, logger *slog.Logger) *Engine {
	return &Engine{
		db:         database,
		transport:  transport,
		notifier:   notifier,
		redactor:   redactor,
		logger:     logger,
		httpClient: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, workers: make(chan struct{}, 6),
	}
}

var _ model.DeployTrigger = (*Engine)(nil)

// FanoutCertificate pushes an issued certificate concurrently to all enabled deployments,
// isolating per-target failures so one failing target never cancels or blocks others.
func (e *Engine) FanoutCertificate(ctx context.Context, certID int64, triggerType string, certJobID *int64) error {
	cert, err := e.db.GetCertificate(ctx, certID)
	if err != nil {
		return err
	}
	deps, err := e.db.ListDeploymentsByCertificate(ctx, certID)
	if err != nil {
		return err
	}

	var enabled []model.Deployment
	for _, d := range deps {
		if d.Enabled {
			enabled = append(enabled, d)
		}
	}
	if len(enabled) == 0 {
		return nil
	}

	if triggerType == "" {
		triggerType = model.TriggerAuto
	}

	type targetOutcome struct {
		dep      model.Deployment
		verified bool
		err      error
	}
	outcomes := make([]targetOutcome, len(enabled))
	var wg sync.WaitGroup

	// Limit queued goroutines as well as simultaneous transport sessions.
	indices := make(chan int)
	for range min(len(enabled), cap(e.workers)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range indices {
				dep := enabled[idx]
				entry, deployErr := e.deployOne(ctx, cert, &dep, triggerType, certJobID, false)
				outcomes[idx] = targetOutcome{dep: dep, err: deployErr, verified: entry != nil && entry.TLSVerified}
			}
		}()
	}
	for idx := range enabled {
		indices <- idx
	}
	close(indices)
	wg.Wait()

	var errMsgs []string
	verified := 0
	for _, out := range outcomes {
		if out.verified {
			verified++
		}
		if out.err != nil {
			errMsgs = append(errMsgs, fmt.Sprintf("%s (id=%d): %v", out.dep.Name, out.dep.ID, out.err))
		}
	}

	if len(errMsgs) > 0 {
		return fmt.Errorf("%d/%d deployments failed: %s", len(errMsgs), len(enabled), strings.Join(errMsgs, "; "))
	}

	e.emitEvent(ctx, model.WebhookEvent{
		Event:   model.WebhookEventCertDeployed,
		Level:   model.AuditLevelInfo,
		Title:   "Certificate deployed to all targets",
		Message: fmt.Sprintf("Certificate %s written to %d target(s), TLS verified on %d", cert.Domain, len(enabled), verified),
		Certificate: &model.WebhookCertRef{
			ID:     cert.ID,
			Domain: cert.Domain,
		},
		Metadata: map[string]any{
			"trigger_type": triggerType,
			"target_count": len(enabled), "verified": verified,
		},
	})

	return nil
}

// DeployTarget pushes a certificate to a single deployment target.
func (e *Engine) DeployTarget(ctx context.Context, deploymentID int64, triggerType string) (*model.DeployLog, error) {
	dep, err := e.db.GetDeployment(ctx, deploymentID)
	if err != nil {
		return nil, err
	}
	release, err := e.db.Operations.Acquire(ctx, "certificate", dep.CertificateID, false)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	cert, err := e.db.GetCertificate(ctx, dep.CertificateID)
	if err != nil {
		return nil, err
	}
	if triggerType == "" {
		triggerType = model.TriggerManual
	}
	return e.deployOne(ctx, cert, dep, triggerType, nil, true)
}

func (e *Engine) deployOne(
	ctx context.Context,
	cert *model.Certificate,
	dep *model.Deployment,
	triggerType string,
	certJobID *int64,
	emitSuccessEvent bool,
) (*model.DeployLog, error) {
	release, err := e.db.Operations.Acquire(ctx, "deployment", dep.ID, false)
	if err != nil {
		return nil, err
	}
	defer release()
	dep, err = e.db.GetDeployment(ctx, dep.ID)
	if err != nil {
		return nil, err
	}
	if dep.RecoveryPending {
		return nil, db.ErrPendingRecovery
	}
	if cert.NeedsReview || (triggerType == model.TriggerAuto && !dep.Enabled) {
		return nil, db.ErrBusy
	}
	hostLock, err := e.db.Operations.Acquire(ctx, "host", dep.HostID, true)
	if err != nil {
		return nil, err
	}
	defer hostLock()
	if err := e.db.CheckRecovery(ctx, dep.HostID, 0); err != nil {
		return nil, err
	}
	select {
	case e.workers <- struct{}{}:
		defer func() { <-e.workers }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	host, err := e.db.GetHost(ctx, dep.HostID)
	if err != nil {
		return nil, err
	}

	fullchainBytes, privkeyBytes, issuerBytes, expectedFP, err := e.loadCertificateFiles(cert)
	if err != nil {
		return nil, err
	}

	logEntry := &model.DeployLog{
		DeploymentID: dep.ID, ExpectedFingerprint: expectedFP,
		CertificateID: cert.ID,
		HostID:        host.ID,
		CertJobID:     certJobID,
		TriggerType:   triggerType,
		Status:        model.JobStatusRunning,
		StartedAt:     time.Now().UTC(),
	}
	if _, err := e.db.CreateDeployLog(ctx, logEntry); err != nil {
		return nil, err
	}
	isInitialDeploy := dep.LastDeployedAt == nil
	if err := e.db.UpdateDeploymentStatus(ctx, dep.ID, model.JobStatusRunning, dep.LastCertFingerprint, "", nil); err != nil {
		return nil, err
	}
	finalCtx := context.WithoutCancel(ctx)

	finishFail := func(errMsg string, exitCode *int, stdout, stderr string, tlsVerified bool, tlsObservedFP string) (*model.DeployLog, error) {
		now := time.Now().UTC()
		errMsg = e.redact(errMsg)
		stdout = e.redact(stdout)
		stderr = e.redact(stderr)

		logEntry.Status = model.JobStatusFailed
		logEntry.ExitCode = exitCode
		logEntry.Stdout = stdout
		logEntry.Stderr = stderr
		logEntry.TLSVerified = tlsVerified
		logEntry.TLSObservedFP = tlsObservedFP
		logEntry.ErrorMessage = errMsg
		logEntry.FinishedAt = &now

		_ = e.db.UpdateDeployLog(finalCtx, logEntry)
		_ = e.db.UpdateDeploymentStatus(finalCtx, dep.ID, model.JobStatusFailed, dep.LastCertFingerprint, errMsg, nil)

		e.emitEvent(ctx, model.WebhookEvent{
			Event:   model.WebhookEventDeployFailed,
			Level:   model.AuditLevelError,
			Title:   "Certificate deployment failed",
			Message: fmt.Sprintf("Deployment %q for %s on host %q failed: %s", dep.Name, cert.Domain, host.Name, errMsg),
			Certificate: &model.WebhookCertRef{
				ID:     cert.ID,
				Domain: cert.Domain,
			},
			Host: &model.WebhookHostRef{
				ID:   host.ID,
				Name: host.Name,
				Host: host.Host,
			},
			Deployment: &model.WebhookDeployRef{
				ID:   dep.ID,
				Name: dep.Name,
			},
			Error: errMsg,
		})

		return logEntry, errors.New(errMsg)
	}

	if err := e.db.CheckDeploymentPaths(ctx, dep); err != nil {
		return finishFail(err.Error(), nil, "", "", false, "")
	}
	fullchainPath, privkeyPath, issuerPath := resolveDeploymentPaths(cert, dep, host)
	if fullchainPath == "" || privkeyPath == "" {
		return finishFail("deployment fullchain_path and privkey_path must not be empty", nil, "", "", false, "")
	}

	certMode := parseFileMode(dep.CertFileMode, 0o644)
	keyMode := parseFileMode(dep.KeyFileMode, 0o600)

	var (
		exitCode  *int
		stdout    string
		stderr    string
		reloadErr error
	)
	pub := publication{HostID: host.ID, DeploymentID: dep.ID, Files: []outputFile{
		{Path: fullchainPath, Mode: certMode, data: fullchainBytes}, {Path: privkeyPath, Mode: keyMode, data: privkeyBytes},
	}}
	if issuerPath != "" {
		pub.Files = append(pub.Files, outputFile{Path: issuerPath, Mode: certMode, data: issuerBytes})
	}
	err = model.WithTransportSession(ctx, e.transport, host, func(sCtx context.Context) error {
		// Fail before preparing any file if the admin endpoint or the
		// configuration cannot be used. A failed preflight is not a rollback.
		var admin *http.Request
		var configuration []byte
		if dep.ReloadMode == model.ReloadModeCaddyAdminAPI {
			var err error
			admin, configuration, err = e.prepareAdminReload(sCtx, dep, host)
			if err != nil {
				return err
			}
		}
		if err := pub.stage(sCtx, e, host); err != nil {
			return err
		}
		if err := pub.install(sCtx, e, host); err != nil {
			return err
		}
		if err := pub.cleanup(sCtx, e, host); err != nil {
			return err
		}
		if admin != nil {
			current, err := e.transport.ReadFile(sCtx, host, host.CaddyHostCaddyfile)
			if err != nil || !bytes.Equal(current, configuration) {
				return errors.New("Caddy 配置发生变化，本次不重载")
			}
		}
		pub.Reload = dep.ReloadMode != model.ReloadModeNone
		if err := pub.persist(sCtx, e); err != nil {
			return err
		}
		if admin != nil {
			exitCode, stdout, stderr, reloadErr = e.sendAdminReload(admin)
		} else {
			exitCode, stdout, stderr, reloadErr = e.executeReload(sCtx, cert, dep, host, fullchainPath, privkeyPath)
		}
		return reloadErr
	})
	if err != nil {
		rbCtx, cancel := context.WithTimeout(finalCtx, 90*time.Second)
		defer cancel()
		if current, getErr := e.db.GetDeployment(rbCtx, dep.ID); getErr == nil && current.RecoveryPending {
			if rbErr := pub.restore(rbCtx, e, cert, dep, host); rbErr != nil {
				err = fmt.Errorf("%w；自动恢复未完成，已阻止后续推送，请核实：%v", err, rbErr)
			} else {
				err = fmt.Errorf("%w；已恢复原文件", err)
			}
		}
		return finishFail(err.Error(), exitCode, stdout, stderr, false, "")
	}
	if err := e.db.SetRecovery(finalCtx, dep.ID, ""); err != nil {
		return finishFail("文件已写入，无法确认恢复记录状态", exitCode, stdout, stderr, false, "")
	}

	tlsVerified := false
	tlsObservedFP := ""
	tlsWarning := ""
	deployedFP := expectedFP
	if dep.TLSVerifyEnabled && exitCode != nil && *exitCode == 0 {
		vHost, vPort, vSNI := resolveTLSVerifyTarget(cert, dep, host)
		observedFP, verifyErr := VerifyTLSFingerprint(ctx, vHost, vPort, vSNI, expectedFP)
		tlsObservedFP = observedFP
		if verifyErr != nil {
			if isInitialDeploy {
				deployedFP = ""
				tlsWarning = e.redact(fmt.Sprintf(
					"Initial deploy succeeded, but live TLS verification on %s:%d (SNI %s) has not matched yet (%v). Update Caddyfile/server config to use the new certificate path and re-push to complete strict verification.",
					vHost, vPort, vSNI, verifyErr,
				))
			} else {
				return finishFail(fmt.Sprintf("TLS verification failed on %s:%d (SNI %s): %v", vHost, vPort, vSNI, verifyErr), exitCode, stdout, stderr, false, observedFP)
			}
		} else {
			tlsVerified = true
		}
	}

	now := time.Now().UTC()
	logEntry.Status = model.JobStatusSuccess
	logEntry.ExitCode = exitCode
	logEntry.Stdout = e.redact(stdout)
	logEntry.Stderr = e.redact(stderr)
	logEntry.TLSVerified = tlsVerified
	logEntry.TLSObservedFP = tlsObservedFP
	logEntry.ErrorMessage = tlsWarning
	logEntry.FinishedAt = &now

	if err := e.db.UpdateDeployLog(finalCtx, logEntry); err != nil {
		return logEntry, err
	}
	state := "unverified"
	switch {
	case tlsVerified:
		state = "verified"
	case dep.TLSVerifyEnabled:
		state = "awaiting_verification"
	case dep.ReloadMode == model.ReloadModeNone:
		state = "written"
	}
	if err := e.db.UpdateDeploymentStatus(finalCtx, dep.ID, model.JobStatusSuccess, deployedFP, tlsWarning, &now, state); err != nil {
		return logEntry, err
	}

	if emitSuccessEvent {
		e.emitEvent(ctx, model.WebhookEvent{
			Event: model.WebhookEventCertDeployed,
			Level: model.AuditLevelInfo,
			Title: "Certificate deployment result", Metadata: map[string]any{"sync_state": state, "verified": tlsVerified},
			Message: fmt.Sprintf("Deployment %q for %s on host %q: %s", dep.Name, cert.Domain, host.Name, state),
			Certificate: &model.WebhookCertRef{
				ID:     cert.ID,
				Domain: cert.Domain,
			},
			Host: &model.WebhookHostRef{
				ID:   host.ID,
				Name: host.Name,
				Host: host.Host,
			},
			Deployment: &model.WebhookDeployRef{
				ID:   dep.ID,
				Name: dep.Name,
			},
		})
	}

	return logEntry, nil
}

func (e *Engine) executeReload(
	ctx context.Context,
	cert *model.Certificate,
	dep *model.Deployment,
	host *model.Host,
	fullchainPath, privkeyPath string,
) (*int, string, string, error) {
	mode := dep.ReloadMode
	if mode == "" {
		if dep.Template == model.DeployTemplateCaddyDocker {
			mode = model.ReloadModeDockerExec
		} else {
			mode = model.ReloadModeNone
		}
	}

	switch mode {
	case model.ReloadModeNone:
		zero := 0
		return &zero, "", "", nil

	case model.ReloadModeDockerExec:
		cmd := strings.TrimSpace(dep.ReloadCommand)
		if cmd == "" {
			container := strings.TrimSpace(host.CaddyContainer)
			if container == "" {
				container = "caddy"
			}
			if err := model.ValidateContainerName(container); err != nil {
				return nil, "", "", fmt.Errorf("invalid caddy container name: %w", err)
			}
			cmd = model.DefaultCaddyReloadCmd(container, host.CaddyContainerCaddyfile)
		}
		res, err := e.transport.Exec(ctx, host, cmd)
		if err != nil {
			return nil, "", "", fmt.Errorf("reload docker_exec: %w", err)
		}
		code := res.ExitCode
		if code != 0 {
			return &code, res.Stdout, res.Stderr, fmt.Errorf("reload command exited with code %d: %s", code, firstNonEmpty(res.Stderr, res.Stdout))
		}
		return &code, res.Stdout, res.Stderr, nil

	case model.ReloadModeCustomCmd:
		cmd := strings.TrimSpace(dep.ReloadCommand)
		if cmd == "" {
			return nil, "", "", errors.New("reload_command is required for custom_cmd mode")
		}
		res, err := e.transport.Exec(ctx, host, cmd)
		if err != nil {
			return nil, "", "", fmt.Errorf("reload custom_cmd: %w", err)
		}
		code := res.ExitCode
		if code != 0 {
			return &code, res.Stdout, res.Stderr, fmt.Errorf("reload command exited with code %d: %s", code, firstNonEmpty(res.Stderr, res.Stdout))
		}
		return &code, res.Stdout, res.Stderr, nil

	case model.ReloadModeCaddyAdminAPI:
		req, _, err := e.prepareAdminReload(ctx, dep, host)
		if err != nil {
			return nil, "", "", err
		}
		return e.sendAdminReload(req)

	case model.ReloadModeWebhook:
		return e.executeWebhookReload(ctx, cert, dep, host, fullchainPath, privkeyPath)

	default:
		return nil, "", "", fmt.Errorf("unsupported reload_mode %q", mode)
	}
}

func (e *Engine) prepareAdminReload(ctx context.Context, dep *model.Deployment, host *model.Host) (*http.Request, []byte, error) {
	rawURL := strings.TrimSpace(dep.ReloadWebhookURL)
	if rawURL == "" {
		rawURL = "http://127.0.0.1:2019/load"
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, nil, errors.New("Caddy Admin API 地址无效")
	}
	if parsed.Path == "" || parsed.Path == "/" {
		parsed.Path = "/load"
	}

	if !strings.HasSuffix(parsed.Path, "/load") || strings.TrimSpace(host.CaddyHostCaddyfile) == "" {
		return nil, nil, errors.New("Caddy /load requires a configured Caddyfile")
	}
	body, err := e.transport.ReadFile(ctx, host, host.CaddyHostCaddyfile)
	if err != nil {
		return nil, nil, fmt.Errorf("read Caddyfile: %w", err)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, nil, errors.New("refusing to load an empty Caddyfile")
	}
	contentType := "text/caddyfile"
	if strings.HasSuffix(strings.ToLower(host.CaddyHostCaddyfile), ".json") || json.Valid(trimmed) {
		var cfg map[string]any
		if json.Unmarshal(trimmed, &cfg) != nil || len(cfg) == 0 {
			return nil, nil, errors.New("refusing to load empty or invalid Caddy JSON")
		}
		contentType = "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Cache-Control", "must-revalidate")

	return req, body, nil
}

func (e *Engine) sendAdminReload(req *http.Request) (*int, string, string, error) {
	resp, err := e.httpClient.Do(req)
	if err != nil {
		code := 1
		return &code, "", err.Error(), fmt.Errorf("caddy admin api request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	respStr := string(respBytes)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		code := 1
		return &code, "", respStr, fmt.Errorf("caddy admin api returned HTTP %d: %s", resp.StatusCode, respStr)
	}
	zero := 0
	return &zero, fmt.Sprintf("HTTP %d %s", resp.StatusCode, respStr), "", nil
}

func (e *Engine) executeWebhookReload(ctx context.Context, cert *model.Certificate, dep *model.Deployment, host *model.Host, fullchainPath, privkeyPath string) (*int, string, string, error) {
	rawURL := strings.TrimSpace(dep.ReloadWebhookURL)
	if rawURL == "" {
		return nil, "", "", errors.New("reload_webhook_url is required for webhook reload mode")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, "", "", errors.New("重载 Webhook 地址无效")
	}

	payload, _ := json.Marshal(map[string]any{
		"event":          "deploy.reload",
		"certificate_id": cert.ID,
		"domain":         cert.Domain,
		"deployment_id":  dep.ID,
		"host_id":        host.ID,
		"fullchain_path": fullchainPath,
		"privkey_path":   privkeyPath,
		"timestamp":      time.Now().UTC(),
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), bytes.NewReader(payload))
	if err != nil {
		return nil, "", "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		code := 1
		return &code, "", err.Error(), fmt.Errorf("reload webhook request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	respStr := string(respBytes)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		code := 1
		return &code, "", respStr, fmt.Errorf("reload webhook returned HTTP %d: %s", resp.StatusCode, respStr)
	}
	zero := 0
	return &zero, fmt.Sprintf("HTTP %d %s", resp.StatusCode, respStr), "", nil
}

func (e *Engine) emitEvent(ctx context.Context, evt model.WebhookEvent) {
	if e.notifier == nil {
		return
	}
	if err := e.notifier.Emit(ctx, evt); err != nil && e.logger != nil {
		e.logger.Warn("failed to emit webhook event", "event", evt.Event, "error", e.redact(err.Error()))
	}
}

func (e *Engine) redact(s string) string {
	if e.redactor == nil || s == "" {
		return s
	}
	return e.redactor.Redact(s)
}

func (e *Engine) loadCertificateFiles(cert *model.Certificate) (fullchain, privkey, issuer []byte, fingerprint string, err error) {
	if cert.CertDir == "" || cert.FingerprintSHA256 == "" {
		return nil, nil, nil, "", ErrCertificateNotIssued
	}
	cfg := &config.Config{DataDir: filepath.Dir(e.db.DBPath())}
	fullchain, privkey, issuer, err = artifacts.Read(artifacts.Dir(cfg, cert), cert.FingerprintSHA256)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("%w: %v", ErrCertificateNotIssued, err)
	}
	return fullchain, privkey, issuer, cert.FingerprintSHA256, nil
}

func resolveDeploymentPaths(cert *model.Certificate, dep *model.Deployment, host *model.Host) (fullchain, privkey, issuer string) {
	fullchain = strings.TrimSpace(dep.FullchainPath)
	privkey = strings.TrimSpace(dep.PrivkeyPath)
	issuer = strings.TrimSpace(dep.IssuerPath)

	if dep.Template == model.DeployTemplateCaddyDocker && (fullchain == "" || privkey == "") {
		baseDir := strings.TrimSpace(host.CaddyHostCertDir)
		if baseDir == "" {
			baseDir = "/opt/caddy/certs"
		}
		sub := CertSubdirName(cert)
		if fullchain == "" {
			fullchain = pathpkg.Join(baseDir, sub, "fullchain.pem")
		}
		if privkey == "" {
			privkey = pathpkg.Join(baseDir, sub, "privkey.pem")
		}
		if issuer == "" {
			issuer = pathpkg.Join(baseDir, sub, "issuer.pem")
		}
	}
	return fullchain, privkey, issuer
}

// CertSubdirName derives a clean, safe directory name under Caddy's certificate directory.
func CertSubdirName(cert *model.Certificate) string {
	if cert == nil {
		return "cert"
	}
	d := strings.TrimSpace(cert.Domain)
	d = strings.TrimPrefix(d, "*.")
	var b strings.Builder
	for _, r := range d {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	s := strings.Trim(b.String(), "._-")
	if s == "" {
		return fmt.Sprintf("cert_%d", cert.ID)
	}
	if len(s) > 210 {
		s = s[:210]
	}
	return fmt.Sprintf("%s-%d", s, cert.ID)
}

func parseFileMode(raw string, def uint32) uint32 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	v, err := strconv.ParseUint(raw, 8, 32)
	if err != nil || v == 0 {
		return def
	}
	return uint32(v)
}
