package db

import (
	"context"

	"ssl-center/internal/model"
)

const verifiedSQL = `d.enabled=1 AND d.last_status='success' AND d.sync_state='verified'
 AND d.tls_verify_enabled=1 AND d.last_cert_fingerprint<>'' AND d.last_cert_fingerprint=c.fingerprint_sha256
 AND d.recovery_pending=0 AND c.needs_review=0`

type CertificateOverview struct {
	Cert                           *model.Certificate
	CA, DNS                        string
	Total, Verified, Failed, Stale int
}

// CertificateOverviews loads all display data in one statement. Credential
// material and private deployment configuration never enter the result.
func (d *DB) CertificateOverviews(ctx context.Context, id int64) ([]CertificateOverview, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return nil, err
	}
	query := `SELECT c.*,a.name,n.name,count(d.id),coalesce(sum(CASE WHEN ` + verifiedSQL + ` THEN 1 ELSE 0 END),0),
 coalesce(sum(d.last_status='failed'),0),
 coalesce(sum(d.last_status='success' AND d.last_cert_fingerprint<>'' AND d.last_cert_fingerprint<>c.fingerprint_sha256),0)
 FROM (SELECT ` + certSelectCols + ` FROM certificates) c
 JOIN ca_accounts a ON a.id=c.ca_account_id JOIN dns_credentials n ON n.id=c.dns_credential_id
 LEFT JOIN deployments d ON d.certificate_id=c.id AND d.enabled=1`
	args := []any{}
	if id > 0 {
		query += " WHERE c.id=?"
		args = append(args, id)
	}
	rows, err := conn.QueryContext(ctx, query+" GROUP BY c.id ORDER BY c.id DESC", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CertificateOverview{}
	for rows.Next() {
		var v CertificateOverview
		v.Cert, err = scanCertificate(rows, &v.CA, &v.DNS, &v.Total, &v.Verified, &v.Failed, &v.Stale)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

type DeploymentOverview struct {
	Deployment          *model.Deployment
	Host                model.Host
	Domain, Fingerprint string
	Review              bool
	PathConflict        bool
}

func (d *DB) DeploymentOverviews(ctx context.Context, certID, hostID int64) ([]DeploymentOverview, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return nil, err
	}
	where, id := "d.host_id=?", hostID
	if certID > 0 {
		where, id = "d.certificate_id=?", certID
	}
	rows, err := conn.QueryContext(ctx, `SELECT d.*,h.name,h.mode,c.domain,c.fingerprint_sha256,c.needs_review
 FROM (SELECT `+deploySelectCols+` FROM deployments) d JOIN hosts h ON h.id=d.host_id
 JOIN certificates c ON c.id=d.certificate_id WHERE `+where+" ORDER BY d.id", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeploymentOverview{}
	for rows.Next() {
		var v DeploymentOverview
		v.Deployment, err = d.scanDeployment(rows, &v.Host.Name, &v.Host.Mode, &v.Domain, &v.Fingerprint, &v.Review)
		if err != nil {
			return nil, err
		}
		dep := v.Deployment
		switch {
		case !dep.Enabled:
			dep.SyncState = "disabled"
		case dep.RecoveryPending:
			dep.SyncState = "recovery_required"
		case dep.LastStatus == "failed" || dep.LastStatus == "running":
			dep.SyncState = dep.LastStatus
		case dep.LastStatus == "success" && (v.Review || v.Fingerprint == "" ||
			(dep.LastCertFingerprint != "" && dep.LastCertFingerprint != v.Fingerprint) ||
			(dep.LastCertFingerprint == "" && dep.SyncState != "awaiting_verification")):
			dep.SyncState = "stale"
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := markCollisions(ctx, conn, out, certID); err != nil {
		return nil, err
	}
	return out, nil
}
