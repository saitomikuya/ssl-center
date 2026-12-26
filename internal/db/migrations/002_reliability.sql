-- Existing renewal thresholds remain explicit. New inherited values use zero.
ALTER TABLE certificates ADD COLUMN needs_review INTEGER NOT NULL DEFAULT 0;
ALTER TABLE certificates ADD COLUMN config_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE deployments ADD COLUMN sync_state TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE deployments ADD COLUMN recovery_pending INTEGER NOT NULL DEFAULT 0;
ALTER TABLE deploy_logs ADD COLUMN expected_fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE caddy_snapshots ADD COLUMN publish_state TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_cert_jobs_cursor ON cert_jobs(certificate_id, id DESC);
CREATE INDEX idx_deploy_logs_cursor ON deploy_logs(deployment_id, id DESC);
CREATE INDEX idx_cert_retry ON certificates(next_retry_at) WHERE next_retry_at IS NOT NULL;

-- A historical "success" without a matching TLS observation is not verified.
UPDATE deployments SET sync_state=CASE
    WHEN last_status='failed' THEN 'failed'
    WHEN last_status<>'success' THEN 'pending'
    WHEN tls_verify_enabled=0 AND reload_mode='none' THEN 'written'
    WHEN tls_verify_enabled=0 THEN 'unverified'
    WHEN last_cert_fingerprint<>'' AND EXISTS (
      SELECT 1 FROM deploy_logs l WHERE l.id=(SELECT max(id) FROM deploy_logs WHERE deployment_id=deployments.id)
      AND l.status='success' AND l.tls_verified=1 AND l.tls_observed_fp=deployments.last_cert_fingerprint
    ) THEN 'verified'
    ELSE 'awaiting_verification' END;

CREATE TABLE webhook_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    webhook_id INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_error TEXT NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(event_id,webhook_id)
);
CREATE INDEX idx_delivery_due ON webhook_deliveries(status,next_attempt);
ALTER TABLE deployments ADD COLUMN recovery_enc TEXT NOT NULL DEFAULT '';
-- Changing the endpoint or its verification policy invalidates prior evidence.
CREATE TRIGGER deployment_changed AFTER UPDATE OF enabled,template,fullchain_path,privkey_path,issuer_path,reload_mode,reload_command,reload_webhook_url,tls_verify_enabled,tls_verify_host,tls_verify_port,tls_verify_sni ON deployments
WHEN OLD.enabled<>NEW.enabled OR OLD.template<>NEW.template OR OLD.fullchain_path<>NEW.fullchain_path OR OLD.privkey_path<>NEW.privkey_path OR OLD.issuer_path<>NEW.issuer_path OR OLD.reload_mode<>NEW.reload_mode OR OLD.reload_command<>NEW.reload_command OR OLD.reload_webhook_url<>NEW.reload_webhook_url OR OLD.tls_verify_enabled<>NEW.tls_verify_enabled OR OLD.tls_verify_host<>NEW.tls_verify_host OR OLD.tls_verify_port<>NEW.tls_verify_port OR OLD.tls_verify_sni<>NEW.tls_verify_sni
BEGIN
 UPDATE deployments SET last_status='pending',sync_state='pending',last_error='',last_cert_fingerprint='' WHERE id=NEW.id;
END;
CREATE TRIGGER host_changed AFTER UPDATE ON hosts
WHEN OLD.host<>NEW.host OR OLD.port<>NEW.port OR OLD.caddy_container<>NEW.caddy_container OR OLD.caddy_host_caddyfile<>NEW.caddy_host_caddyfile OR OLD.caddy_container_caddyfile<>NEW.caddy_container_caddyfile
BEGIN
 UPDATE deployments SET last_status='pending',sync_state='pending',last_error='',last_cert_fingerprint='' WHERE host_id=NEW.id;
END;
