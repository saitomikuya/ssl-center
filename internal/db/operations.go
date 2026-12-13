package db

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"ssl-center/internal/model"
)

var ErrBusy = errors.New("resource has an active operation")

// Operations coordinates network work and short metadata updates in this
// single-process service. A waiter owns a reference until it exits or cancels.
type Operations struct {
	mu    sync.Mutex
	slots map[string]*slot
}
type slot struct {
	ch   chan struct{}
	refs int
}

func (o *Operations) Acquire(ctx context.Context, kind string, id int64, wait bool) (func(), error) {
	key := fmt.Sprintf("%s:%d", kind, id)
	o.mu.Lock()
	if o.slots == nil {
		o.slots = make(map[string]*slot)
	}
	s := o.slots[key]
	if s == nil {
		s = &slot{ch: make(chan struct{}, 1)}
		o.slots[key] = s
	}
	s.refs++
	o.mu.Unlock()
	drop := func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		s.refs--
		if s.refs == 0 {
			delete(o.slots, key)
		}
	}
	release := func() { <-s.ch; drop() }
	if !wait {
		select {
		case s.ch <- struct{}{}:
			return release, nil
		default:
			drop()
			return nil, ErrBusy
		}
	}
	select {
	case s.ch <- struct{}{}:
		return release, nil
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	}
}

// UpdateCertificateConfig is the only API write for a normal edit. A name,
// renewal threshold or switch can be changed while the order is running.
func (d *DB) UpdateCertificateConfig(ctx context.Context, c *model.Certificate, reset bool) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return err
	}
	query := `UPDATE certificates SET name=?,domain=?,sans_json=?,ca_account_id=?,dns_credential_id=?,zone_override=?,key_type=?,renew_before_days=?,auto_renew=?,config_version=config_version+1,updated_at=?`
	if reset {
		query += `,status='pending',issuer_name='',issued_sans_json='[]',fingerprint_sha256='',not_before=NULL,not_after=NULL,last_issued_at=NULL,last_error='',retry_count=0,next_retry_at=NULL,last_expiring_notified_at=NULL,cert_dir='',needs_review=0`
	}
	result, err := conn.ExecContext(ctx, query+" WHERE id=? AND config_version=?", c.Name, c.Domain, c.SANsJSON, c.CAAccountID, c.DNSCredentialID, c.ZoneOverride, c.KeyType, c.RenewBeforeDays, c.AutoRenew, formatDBTime(time.Now()), c.ID, c.ConfigVersion)
	if err != nil {
		return mapSQLiteErr(err)
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrConflict
	}
	return nil
}

// Issuance never writes user settings. Check the order inputs rather than
// blocking a harmless name/threshold edit.
func (d *DB) UpdateCertificateResult(ctx context.Context, c *model.Certificate) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return err
	}
	res, err := conn.ExecContext(ctx, `UPDATE certificates SET status=?,issuer_name=?,issued_sans_json=?,fingerprint_sha256=?,not_before=?,not_after=?,last_issued_at=?,last_error=?,retry_count=?,next_retry_at=?,last_expiring_notified_at=?,cert_dir=?,updated_at=?,needs_review=?
 WHERE id=? AND domain=? AND sans_json=? AND ca_account_id=? AND dns_credential_id=? AND zone_override=? AND key_type=?`,
		c.Status, c.IssuerName, c.IssuedSANsJSON, c.FingerprintSHA256, formatNullDBTime(c.NotBefore), formatNullDBTime(c.NotAfter), formatNullDBTime(c.LastIssuedAt), c.LastError, c.RetryCount, formatNullDBTime(c.NextRetryAt), formatNullDBTime(c.LastExpiringNotifiedAt), c.CertDir, formatDBTime(time.Now()), c.NeedsReview, c.ID, c.Domain, c.SANsJSON, c.CAAccountID, c.DNSCredentialID, c.ZoneOverride, c.KeyType)
	if err != nil {
		return mapSQLiteErr(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrConflict
	}
	return nil
}

func (d *DB) UpdateExpiration(ctx context.Context, c *model.Certificate) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return false
	}
	res, err := conn.ExecContext(ctx, `UPDATE certificates SET status=?,last_expiring_notified_at=? WHERE id=? AND fingerprint_sha256=? AND status<>'issuing' AND (status<>'error' OR ?='error')
    AND needs_review=0 AND config_version=? AND (updated_at=? OR updated_at=?)`,
		c.Status, formatNullDBTime(c.LastExpiringNotifiedAt), c.ID, c.FingerprintSHA256, c.Status, c.ConfigVersion,
		formatDBTime(c.UpdatedAt), c.UpdatedAt.UTC().Format("2006-01-02 15:04:05"))
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// RecoverInterrupted runs before admitting work, including after restoring an
// archive. Never silently retry an order whose external outcome is unknown.
func (d *DB) RecoverInterrupted(ctx context.Context) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		`UPDATE certificates SET status='error',last_error='签发中断，请核实 CA 订单与本地证书后手动重试',needs_review=1,next_retry_at=NULL WHERE status='issuing' OR id IN(SELECT certificate_id FROM cert_jobs WHERE status IN('pending','running') AND current_stage NOT IN ('trigger_deploy') AND NOT (current_stage='save_cert' AND coalesce(julianday(certificates.last_issued_at)>=julianday(cert_jobs.started_at),0)))`,
		`UPDATE cert_jobs SET status='failed',finished_at=CURRENT_TIMESTAMP,error_message='任务中断，请核实签发及部署结果',logs=logs||char(10)||'任务中断，请核实签发及部署结果' WHERE status IN ('pending','running')`,
		`UPDATE deployments SET last_status='failed',sync_state='failed',last_error='推送中断，请核实目标文件和运行状态' WHERE last_status='running' OR id IN(SELECT deployment_id FROM deploy_logs WHERE status='running')`,
		`UPDATE deploy_logs SET status='failed',finished_at=CURRENT_TIMESTAMP,error_message='推送中断，请核实目标文件和运行状态' WHERE status='running'`,
		`UPDATE caddy_snapshots SET publish_state='unknown',reload_ok=0,reload_output='发布中断，请核实配置及运行状态' WHERE publish_state='publishing'`,
		`UPDATE webhook_deliveries SET status='queued' WHERE status='sending'`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (d *DB) Ready(ctx context.Context) bool {
	if d.Blocked() || !d.Traffic.TryRLock() {
		return false
	}
	defer d.Traffic.RUnlock()
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.sql == nil {
		return false
	}
	var v int
	return d.sql.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v) == nil && v == SchemaVersion
}

func (d *DB) SetCertificateDir(ctx context.Context, id int64, dir string) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "UPDATE certificates SET cert_dir=? WHERE id=?", dir, id)
	return err
}
func (d *DB) MarkCertificateReview(ctx context.Context, id int64, reason string) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "UPDATE certificates SET status='error',needs_review=1,last_error=?,next_retry_at=NULL WHERE id=?", reason, id)
	return err
}

// A restored backup must not resend stale notifications to external systems.
func (d *DB) QuarantineDeliveries(ctx context.Context) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "UPDATE webhook_deliveries SET status='failed',last_error='来自恢复的备份，已停止自动投递' WHERE status IN ('queued','sending')")
	return err
}
func (d *DB) BlockTraffic() { d.blocked.Store(true) }
func (d *DB) Blocked() bool { return d.blocked.Load() }

var ErrPendingRecovery = errors.New("该主机有未完成的部署，请先到部署目标核对并恢复旧文件")

// Check the journal under the same host/certificate operation lock as the
// upcoming mutation. Reading, diagnostic work and SSH credential repair remain
// available if a remote write was interrupted.
func (d *DB) CheckRecovery(ctx context.Context, hostID, certID int64) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return err
	}
	var pending bool
	err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM deployments
 WHERE recovery_pending=1 AND (host_id=? OR certificate_id=?))`, hostID, certID).Scan(&pending)
	if err != nil {
		return err
	}
	if pending {
		return ErrPendingRecovery
	}
	return nil
}
