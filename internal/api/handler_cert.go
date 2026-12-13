package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"ssl-center/internal/artifacts"

	"ssl-center/internal/acme"
	"ssl-center/internal/config"
	"ssl-center/internal/db"
	"ssl-center/internal/model"
)

// CertHandler serves /api/v1/certificates and /api/v1/cert-jobs endpoints.
type CertHandler struct {
	db     *db.DB
	cfg    *config.Config
	issuer *acme.Issuer
}

// NewCertHandler constructs a CertHandler.
func NewCertHandler(database *db.DB, cfg *config.Config, issuer *acme.Issuer) *CertHandler {
	return &CertHandler{
		db:     database,
		cfg:    cfg,
		issuer: issuer,
	}
}

// List handles GET /api/v1/certificates.
func (h *CertHandler) List(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	out, err := h.overviews(ctx, 0)
	if err != nil {
		MapDBError(w, err)
		return
	}
	OK(w, out)
}

// Create handles POST /api/v1/certificates.
func (h *CertHandler) Create(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req model.CreateCertRequest
	if err := BindJSON(r, &req); err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, "Invalid JSON request body", nil)
		return
	}

	domain := model.NormalizeDomain(req.Domain)
	if domain == "" {
		Fail(w, http.StatusBadRequest, CodeBadRequest, "domain is required", nil)
		return
	}

	caID := req.CAAccountID
	if caID == 0 {
		defCA, err := h.db.GetDefaultCAAccount(ctx)
		if err != nil {
			Fail(w, http.StatusBadRequest, CodeBadRequest, "ca_account_id is required when no default CA account is set", nil)
			return
		}
		caID = defCA.ID
	} else if _, err := h.db.GetCAAccount(ctx, caID); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			Fail(w, http.StatusBadRequest, CodeBadRequest, "Referenced ca_account_id does not exist", nil)
			return
		}
		MapDBError(w, err)
		return
	}

	if req.DNSCredentialID <= 0 {
		Fail(w, http.StatusBadRequest, CodeBadRequest, "dns_credential_id is required", nil)
		return
	}
	if _, err := h.db.GetDNSCredential(ctx, req.DNSCredentialID); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			Fail(w, http.StatusBadRequest, CodeBadRequest, "Referenced dns_credential_id does not exist", nil)
			return
		}
		MapDBError(w, err)
		return
	}

	keyType := strings.ToUpper(strings.TrimSpace(req.KeyType))
	if keyType == "" {
		keyType = model.KeyTypeEC256
	}
	if _, err := acme.KeyTypeToLego(keyType); err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, err.Error(), nil)
		return
	}

	renewBefore, err := renewalChoice(req.RenewBeforeDays, req.InheritRenew, 0)
	if err != nil {
		Fail(w, 400, CodeBadRequest, err.Error(), nil)
		return
	}
	autoRenew := true
	if req.AutoRenew != nil {
		autoRenew = *req.AutoRenew
	}

	names, zone, err := model.ValidateNames(domain, req.SANs, req.ZoneOverride)
	if err != nil {
		Fail(w, 400, CodeBadRequest, err.Error(), nil)
		return
	}
	domain = names[0]
	sansJSON, _ := json.Marshal(names[1:])

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = domain
	}

	cert := &model.Certificate{
		Name:            name,
		Domain:          domain,
		SANsJSON:        string(sansJSON),
		CAAccountID:     caID,
		DNSCredentialID: req.DNSCredentialID,
		ZoneOverride:    zone,
		KeyType:         keyType,
		RenewBeforeDays: renewBefore,
		AutoRenew:       autoRenew,
		Status:          model.CertStatusPending,
		IssuedSANsJSON:  "[]",
	}

	if _, err := h.db.CreateCertificate(ctx, cert); err != nil {
		MapDBError(w, err)
		return
	}

	h.recordAudit(ctx, "cert.created", model.AuditLevelInfo, cert.ID, cert.Domain, fmt.Sprintf("Created certificate %s", cert.Domain), ClientIPFromContext(ctx))

	dto, err := h.buildCertificateDTO(ctx, cert)
	if err != nil {
		MapDBError(w, err)
		return
	}
	Created(w, dto)
}

// Get handles GET /api/v1/certificates/{id}.
func (h *CertHandler) Get(w http.ResponseWriter, r *http.Request) {
	id, err := URLParamInt64(r, "id")
	if err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, err.Error(), nil)
		return
	}
	cert, err := h.db.GetCertificate(r.Context(), id)
	if err != nil {
		MapDBError(w, err)
		return
	}
	dto, err := h.buildCertificateDTO(r.Context(), cert)
	if err != nil {
		MapDBError(w, err)
		return
	}
	OK(w, dto)
}

// Update handles PUT /api/v1/certificates/{id}.
// If the primary domain changes, removes old on-disk artifacts and resets issued state.
func (h *CertHandler) Update(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := URLParamInt64(r, "id")
	if err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, err.Error(), nil)
		return
	}
	cert, err := h.db.GetCertificate(ctx, id)
	if err != nil {
		MapDBError(w, err)
		return
	}

	var req model.UpdateCertRequest
	if err := BindJSON(r, &req); err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, "Invalid JSON request body", nil)
		return
	}

	original := *cert
	if req.ConfigVersion != nil && *req.ConfigVersion != original.ConfigVersion {
		Fail(w, 409, CodeConflict, "证书配置已变更，请刷新后重试", nil)
		return
	}
	if req.Domain != nil {
		nd := model.NormalizeDomain(*req.Domain)
		if nd == "" {
			Fail(w, http.StatusBadRequest, CodeBadRequest, "domain cannot be empty", nil)
			return
		}
		if nd != cert.Domain {
			cert.Domain = nd
		}
	}

	if req.Name != nil {
		trimmed := strings.TrimSpace(*req.Name)
		if trimmed != "" {
			cert.Name = trimmed
		}
	}
	if req.SANs != nil {
		sans := normalizeSANs(req.SANs)
		b, _ := json.Marshal(sans)
		cert.SANsJSON = string(b)
	}
	if req.CAAccountID != nil {
		if _, err := h.db.GetCAAccount(ctx, *req.CAAccountID); err != nil {
			if errors.Is(err, db.ErrNotFound) {
				Fail(w, http.StatusBadRequest, CodeBadRequest, "Referenced ca_account_id does not exist", nil)
				return
			}
			MapDBError(w, err)
			return
		}
		cert.CAAccountID = *req.CAAccountID
	}
	if req.DNSCredentialID != nil {
		if _, err := h.db.GetDNSCredential(ctx, *req.DNSCredentialID); err != nil {
			if errors.Is(err, db.ErrNotFound) {
				Fail(w, http.StatusBadRequest, CodeBadRequest, "Referenced dns_credential_id does not exist", nil)
				return
			}
			MapDBError(w, err)
			return
		}
		cert.DNSCredentialID = *req.DNSCredentialID
	}
	if req.ZoneOverride != nil {
		cert.ZoneOverride = model.NormalizeDomain(*req.ZoneOverride)
	}
	if req.KeyType != nil {
		kt := strings.ToUpper(strings.TrimSpace(*req.KeyType))
		if _, err := acme.KeyTypeToLego(kt); err != nil {
			Fail(w, http.StatusBadRequest, CodeBadRequest, err.Error(), nil)
			return
		}
		cert.KeyType = kt
	}
	cert.RenewBeforeDays, err = renewalChoice(req.RenewBeforeDays, req.InheritRenew, cert.RenewBeforeDays)
	if err != nil {
		Fail(w, 400, CodeBadRequest, err.Error(), nil)
		return
	}
	if req.AutoRenew != nil {
		cert.AutoRenew = *req.AutoRenew
	}

	names, zone, err := model.ValidateNames(cert.Domain, parseStringSlice(cert.SANsJSON), cert.ZoneOverride)
	if err != nil {
		Fail(w, 400, CodeBadRequest, err.Error(), nil)
		return
	}
	sans, _ := json.Marshal(names[1:])
	cert.Domain, cert.ZoneOverride, cert.SANsJSON = names[0], zone, string(sans)
	domainChanged := cert.Domain != original.Domain
	critical := domainChanged || cert.SANsJSON != original.SANsJSON || cert.CAAccountID != original.CAAccountID || cert.DNSCredentialID != original.DNSCredentialID || cert.KeyType != original.KeyType || cert.ZoneOverride != original.ZoneOverride
	if critical {
		release, err := h.db.Operations.Acquire(ctx, "certificate", id, false)
		if err != nil {
			MapDBError(w, err)
			return
		}
		defer release()
	}
	if domainChanged {
		if err := h.db.CheckRecovery(ctx, 0, id); err != nil {
			MapDBError(w, err)
			return
		}
		h.db.Artifacts.Lock()
		defer h.db.Artifacts.Unlock()
	}
	if err := h.db.UpdateCertificateConfig(ctx, cert, domainChanged); err != nil {
		MapDBError(w, err)
		return
	}
	if domainChanged {
		cleanupCertDiskDir(h.cfg, cert)
	}
	h.recordAudit(ctx, "cert.updated", model.AuditLevelInfo, cert.ID, cert.Domain, fmt.Sprintf("Updated certificate %s", cert.Domain), ClientIPFromContext(ctx))

	dto, err := h.buildCertificateDTO(ctx, cert)
	if err != nil {
		MapDBError(w, err)
		return
	}
	OK(w, dto)
}

// Delete handles DELETE /api/v1/certificates/{id}.
// Removes DB record (cascading deployments/jobs) and deletes on-disk cert directory.
func (h *CertHandler) Delete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := URLParamInt64(r, "id")
	if err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, err.Error(), nil)
		return
	}
	release, err := h.db.Operations.Acquire(ctx, "certificate", id, false)
	if err != nil {
		MapDBError(w, err)
		return
	}
	defer release()
	if err := h.db.CheckRecovery(ctx, 0, id); err != nil {
		MapDBError(w, err)
		return
	}
	h.db.Artifacts.Lock()
	defer h.db.Artifacts.Unlock()
	cert, err := h.db.GetCertificate(ctx, id)
	if err != nil {
		MapDBError(w, err)
		return
	}
	if err := h.db.DeleteCertificate(ctx, id); err != nil {
		MapDBError(w, err)
		return
	}
	cleanupCertDiskDir(h.cfg, cert)
	h.recordAudit(ctx, "cert.deleted", model.AuditLevelInfo, cert.ID, cert.Domain, fmt.Sprintf("Deleted certificate %s", cert.Domain), ClientIPFromContext(ctx))
	OK(w, map[string]any{"deleted": true})
}

func (h *CertHandler) RenewalInfo(w http.ResponseWriter, r *http.Request) {
	id, err := URLParamInt64(r, "id")
	if err != nil {
		Fail(w, 400, CodeBadRequest, err.Error(), nil)
		return
	}
	advice, err := h.issuer.RenewalAdvice(r.Context(), id)
	if err != nil {
		MapDBError(w, err)
		return
	}
	OK(w, advice)
}

// Issue handles POST /api/v1/certificates/{id}/issue.
func (h *CertHandler) Issue(w http.ResponseWriter, r *http.Request) {
	id, err := URLParamInt64(r, "id")
	if err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, err.Error(), nil)
		return
	}
	job, err := h.issuer.StartIssueAsync(r.Context(), id, model.TriggerManual)
	if err != nil {
		if errors.Is(err, acme.ErrIssuanceInProgress) {
			Fail(w, http.StatusConflict, CodeConflict, "Certificate issuance already in progress", nil)
			return
		}
		MapDBError(w, err)
		return
	}
	Accepted(w, model.IssueCertResponse{JobID: job.ID})
}

// ListJobs handles GET /api/v1/certificates/{id}/jobs.
func (h *CertHandler) ListJobs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := URLParamInt64(r, "id")
	if err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, err.Error(), nil)
		return
	}
	if _, err := h.db.GetCertificate(ctx, id); err != nil {
		MapDBError(w, err)
		return
	}
	jobs, err := h.db.ListCertJobsByCertificate(ctx, id, 50, summaryOptions(r)...)
	if err != nil {
		MapDBError(w, err)
		return
	}
	out := make([]model.CertJobDTO, 0, len(jobs))
	for i := range jobs {
		out = append(out, toCertJobDTO(&jobs[i]))
	}
	OK(w, out)
}

// GetJob handles GET /api/v1/cert-jobs/{jobId}.
func (h *CertHandler) GetJob(w http.ResponseWriter, r *http.Request) {
	jobID, err := URLParamInt64(r, "jobId")
	if err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, err.Error(), nil)
		return
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if r.URL.Query().Get("download") == "1" {
		size, err := h.db.CertLogSize(r.Context(), jobID)
		if err != nil {
			MapDBError(w, err)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=job-%d.log", jobID))
		w.WriteHeader(http.StatusOK)
		if err := h.db.WriteCertLog(r.Context(), jobID, size, w); err != nil {
			// Headers are committed. An incomplete transfer must not look like
			// a successful download or have a JSON error appended to the log.
			return
		}
		return
	}
	job, start, err := h.db.CertJobWindow(r.Context(), jobID, offset, r.URL.Query().Get("tail") == "1")
	if err != nil {
		MapDBError(w, err)
		return
	}
	w.Header().Set("X-Log-Offset", strconv.Itoa(start))
	dto := toCertJobDTO(job)
	dto.LogOffset = start
	OK(w, dto)
}

// GetPEM handles POST /api/v1/certificates/{id}/pem.
func (h *CertHandler) GetPEM(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := URLParamInt64(r, "id")
	if err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, err.Error(), nil)
		return
	}
	var req model.CertPEMRequest
	if r.Body != nil {
		_ = BindJSON(r, &req)
	}

	w.Header().Set("Cache-Control", "no-store, private")
	h.db.Artifacts.RLock()
	cert, err := h.db.GetCertificate(ctx, id)
	if err != nil {
		h.db.Artifacts.RUnlock()
		MapDBError(w, err)
		return
	}
	fullchain, privkey, issuerPEM, err := artifacts.Read(artifacts.Dir(h.cfg, cert), cert.FingerprintSHA256)
	h.db.Artifacts.RUnlock()
	if err != nil {
		Fail(w, 404, CodeNotFound, "证书版本不存在或文件校验失败", nil)
		return
	}
	resp := model.CertPEMResponse{
		FullchainPEM:      string(fullchain),
		IssuerPEM:         string(issuerPEM),
		FingerprintSHA256: cert.FingerprintSHA256,
	}
	if req.IncludePrivateKey {
		resp.PrivkeyPEM = string(privkey)
		h.recordAudit(ctx, "cert.key_exported", model.AuditLevelWarn, cert.ID, cert.Domain, fmt.Sprintf("Exported private key PEM for %s", cert.Domain), ClientIPFromContext(ctx))
	}

	OK(w, resp)
}

// DownloadBundle handles GET /api/v1/certificates/{id}/bundle.zip.
func (h *CertHandler) DownloadBundle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := URLParamInt64(r, "id")
	if err != nil {
		Fail(w, http.StatusBadRequest, CodeBadRequest, err.Error(), nil)
		return
	}
	w.Header().Set("Cache-Control", "no-store, private")
	h.db.Artifacts.RLock()
	cert, err := h.db.GetCertificate(ctx, id)
	if err != nil {
		h.db.Artifacts.RUnlock()
		MapDBError(w, err)
		return
	}
	fullchain, privkey, issuerPEM, err := artifacts.Read(artifacts.Dir(h.cfg, cert), cert.FingerprintSHA256)
	h.db.Artifacts.RUnlock()
	if err != nil {
		Fail(w, 404, CodeNotFound, "证书版本不存在或文件校验失败", nil)
		return
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"fullchain.pem", fullchain, 0o644},
		{"privkey.pem", privkey, 0o600},
		{"issuer.pem", issuerPEM, 0o644},
	}
	for _, f := range files {
		hdr := &zip.FileHeader{
			Name:     f.name,
			Method:   zip.Deflate,
			Modified: time.Now().UTC(),
		}
		hdr.SetMode(f.mode)
		wEntry, err := zw.CreateHeader(hdr)
		if err != nil {
			Fail(w, http.StatusInternalServerError, CodeInternalError, "Failed to create zip entry", nil)
			return
		}
		if _, err := wEntry.Write(f.data); err != nil {
			Fail(w, http.StatusInternalServerError, CodeInternalError, "Failed to write zip entry", nil)
			return
		}
	}
	if err := zw.Close(); err != nil {
		Fail(w, http.StatusInternalServerError, CodeInternalError, "Failed to finalize zip archive", nil)
		return
	}

	h.recordAudit(ctx, "cert.bundle_downloaded", model.AuditLevelWarn, cert.ID, cert.Domain, fmt.Sprintf("Downloaded certificate ZIP bundle for %s", cert.Domain), ClientIPFromContext(ctx))

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="cert_%d.zip"`, cert.ID))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (h *CertHandler) buildCertificateDTO(ctx context.Context, cert *model.Certificate) (model.CertificateDTO, error) {
	rows, err := h.overviews(ctx, cert.ID)
	if err != nil {
		return model.CertificateDTO{}, err
	}
	if len(rows) == 0 {
		return model.CertificateDTO{}, db.ErrNotFound
	}
	return rows[0], nil
}

func renewalChoice(days *int, inherit *bool, old int) (int, error) {
	if inherit != nil && *inherit {
		if days != nil {
			return 0, errors.New("继承全局时请勿同时填写自定义天数")
		}
		return 0, nil
	}
	if days == nil {
		if inherit != nil && old == 0 {
			return 0, errors.New("请设置自定义提前天数")
		}
		return old, nil
	}
	if *days < 1 || *days > 365 {
		return 0, errors.New("续期提前天数应为 1 至 365 的整数")
	}
	return *days, nil
}

func (h *CertHandler) overviews(ctx context.Context, id int64) ([]model.CertificateDTO, error) {
	rows, err := h.db.CertificateOverviews(ctx, id)
	if err != nil {
		return nil, err
	}
	settings, err := h.db.GetSettingsDTO(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	loc := h.cfg.Location()
	next := acme.NextInspectTime(now, settings.InspectTime, loc)
	out := make([]model.CertificateDTO, 0, len(rows))
	for _, v := range rows {
		c := v.Cert
		dto := toCertificateDTO(c, v.CA, v.DNS, v.Total, v.Verified, v.Failed, now)
		dto.DeploymentStale = v.Stale
		dto.ConfigVersion = c.ConfigVersion
		dto.NeedsReview = c.NeedsReview
		dto.CertDir = artifacts.Dir(h.cfg, c)
		dto.InheritRenew = c.RenewBeforeDays <= 0
		if dto.InheritRenew {
			dto.RenewBeforeDays = settings.RenewBeforeDays
		}
		if c.NotAfter != nil {
			at := c.NotAfter.Add(-time.Duration(dto.RenewBeforeDays) * 24 * time.Hour)
			dto.RenewAt = &at
		}
		dto.NextInspection = &next
		dto.ExpectedOrderAt = acme.EstimateOrderAt(c, next, dto.RenewAt, settings.InspectTime, loc)
		dto.DueNext = acme.RenewalDue(c, settings.RenewBeforeDays, next) && (c.NextRetryAt == nil || !c.NextRetryAt.After(next))
		out = append(out, dto)
	}
	return out, nil
}

func (h *CertHandler) recordAudit(ctx context.Context, evtType, level string, certID int64, domain, msg, actorIP string) {
	meta, _ := json.Marshal(map[string]any{"certificate_id": certID, "domain": domain})
	_, _ = h.db.CreateAuditEvent(ctx, &model.AuditEvent{
		EventType:  evtType,
		Level:      level,
		TargetType: "certificate",
		TargetID:   &certID,
		TargetName: domain,
		Message:    msg,
		MetaJSON:   string(meta),
		ActorIP:    actorIP,
	})
}

func toCertificateDTO(cert *model.Certificate, caName, dnsName string, depTotal, depSuccess, depFailed int, now time.Time) model.CertificateDTO {
	var daysRemaining *int
	if cert.NotAfter != nil {
		days := int(math.Floor(cert.NotAfter.Sub(now).Hours() / 24))
		daysRemaining = &days
	}

	return model.CertificateDTO{
		ID:                cert.ID,
		Name:              cert.Name,
		Domain:            cert.Domain,
		SANs:              parseStringSlice(cert.SANsJSON),
		CAAccountID:       cert.CAAccountID,
		CAAccountName:     caName,
		DNSCredentialID:   cert.DNSCredentialID,
		DNSCredentialName: dnsName,
		ZoneOverride:      cert.ZoneOverride,
		KeyType:           cert.KeyType,
		RenewBeforeDays:   cert.RenewBeforeDays,
		AutoRenew:         cert.AutoRenew,
		Status:            cert.Status,
		IssuerName:        cert.IssuerName,
		IssuedSANs:        parseStringSlice(cert.IssuedSANsJSON),
		FingerprintSHA256: cert.FingerprintSHA256,
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
		DaysRemaining:     daysRemaining,
		LastIssuedAt:      cert.LastIssuedAt,
		LastError:         cert.LastError,
		RetryCount:        cert.RetryCount,
		NextRetryAt:       cert.NextRetryAt,
		CertDir:           cert.CertDir,
		DeploymentTotal:   depTotal,
		DeploymentSuccess: depSuccess,
		DeploymentFailed:  depFailed,
		CreatedAt:         cert.CreatedAt,
		UpdatedAt:         cert.UpdatedAt,
	}
}

func toCertJobDTO(job *model.CertJob) model.CertJobDTO {
	return model.CertJobDTO{
		ID:            job.ID,
		CertificateID: job.CertificateID,
		TriggerType:   job.TriggerType,
		Status:        job.Status,
		CurrentStage:  job.CurrentStage,
		Stages:        parseJobStages(job.StagesJSON),
		Logs:          job.Logs,
		ErrorMessage:  job.ErrorMessage,
		StartedAt:     job.StartedAt,
		FinishedAt:    job.FinishedAt,
	}
}

func normalizeSANs(sans []string) []string {
	out := make([]string, 0, len(sans))
	seen := make(map[string]struct{}, len(sans))
	for _, s := range sans {
		ns := model.NormalizeDomain(s)
		if ns == "" {
			continue
		}
		if _, ok := seen[ns]; !ok {
			seen[ns] = struct{}{}
			out = append(out, ns)
		}
	}
	return out
}

func parseStringSlice(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return make([]string, 0)
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return make([]string, 0)
	}
	return out
}

func cleanupCertDiskDir(cfg *config.Config, cert *model.Certificate) {
	acme.CleanupCertDir(cfg, cert)
}

func summaryOptions(r *http.Request) []int64 {
	if r.URL.Query().Get("summary") != "1" {
		return nil
	}
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	return []int64{max(0, before)}
}
