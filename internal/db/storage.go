package db

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type StorageUsage struct {
	Database      int64 `json:"database_bytes"`
	Certificates  int64 `json:"certificate_bytes"`
	Snapshots     int64 `json:"snapshot_bytes"`
	RestorePoints int64 `json:"restore_point_bytes"`
	Free          int64 `json:"free_bytes"`
}

func (d *DB) Storage(ctx context.Context) (StorageUsage, error) {
	var s StorageUsage
	file := d.DBPath()
	root := filepath.Dir(file)
	for _, name := range []string{file, file + "-wal", file + "-shm"} {
		if st, err := os.Stat(name); err == nil {
			s.Database += st.Size()
		}
	}
	s.Free = availableBytes(root)
	err := filepath.WalkDir(root, func(name string, de fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == root {
			return nil
		}
		rel, _ := filepath.Rel(root, name)
		prefix, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
		if prefix != "certs" && !strings.HasPrefix(prefix, "pre_restore_") {
			if de.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if de.Type().IsRegular() {
			st, err := de.Info()
			if err == nil {
				if prefix == "certs" {
					s.Certificates += st.Size()
				} else {
					s.RestorePoints += st.Size()
				}
			}
		}
		return nil
	})
	if err != nil {
		return s, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return s, err
	}
	err = conn.QueryRowContext(ctx, "SELECT coalesce(sum(length(cast(content AS blob))),0) FROM caddy_snapshots").Scan(&s.Snapshots)
	return s, err
}

type Attention struct {
	CA       bool      `json:"has_ca"`
	DNS      bool      `json:"has_dns"`
	Alerts   bool      `json:"has_alerts"`
	Failures int       `json:"delivery_failures"`
	Retries  int       `json:"retries"`
	Review   int       `json:"review"`
	Due      int       `json:"due"`
	Stale    int       `json:"stale"`
	Last     string    `json:"last_inspection"`
	Next     time.Time `json:"next_inspection"`
	Timezone string    `json:"timezone"`
	AsOf     time.Time `json:"as_of"`
}

func (d *DB) Attention(ctx context.Context, next time.Time, tz string, days int) (Attention, error) {
	a := Attention{Next: next, Timezone: tz, AsOf: time.Now().UTC()}
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return a, err
	}
	err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ca_accounts),EXISTS(SELECT 1 FROM dns_credentials),
 EXISTS(SELECT 1 FROM webhooks WHERE enabled=1),(SELECT count(*) FROM webhook_deliveries WHERE status='failed'),
 coalesce(sum(next_retry_at IS NOT NULL AND auto_renew=1),0),coalesce(sum(needs_review),0),
 coalesce(sum(auto_renew=1 AND needs_review=0 AND status<>'issuing' AND (next_retry_at IS NULL OR next_retry_at<=?) AND
 (not_after IS NULL OR fingerprint_sha256='' OR julianday(not_after)-julianday(?)<=coalesce(nullif(renew_before_days,0),?))),0),
 (SELECT count(*) FROM deployments d JOIN certificates c ON d.certificate_id=c.id WHERE d.enabled=1 AND d.last_status='success' AND d.last_cert_fingerprint<>'' AND d.last_cert_fingerprint<>c.fingerprint_sha256),
 coalesce((SELECT value FROM settings WHERE key='last_inspection_completed'),'') FROM certificates`,
		formatDBTime(next), formatDBTime(next), days).Scan(&a.CA, &a.DNS, &a.Alerts, &a.Failures, &a.Retries, &a.Review, &a.Due, &a.Stale, &a.Last)
	return a, err
}

// ExternalPaths is a credential-free inventory for post-restore review.
// These paths belong to the target host, never to the internal certificate store.
type ExternalPath struct {
	ID            int64  `json:"id"`
	HostID        int64  `json:"host_id"`
	Host          string `json:"host"`
	CertificateID int64  `json:"certificate_id"`
	Domain        string `json:"domain"`
	Chain         string `json:"chain"`
	Key           string `json:"key"`
	Issuer        string `json:"issuer"`
	Enabled       bool   `json:"enabled"`
}

func (d *DB) ExternalPaths(ctx context.Context, before int64) ([]ExternalPath, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	conn, err := d.conn()
	if err != nil {
		return nil, err
	}
	rows, err := conn.QueryContext(ctx, `SELECT d.id,h.id,h.name,c.id,c.domain,d.fullchain_path,d.privkey_path,d.issuer_path,d.enabled
 FROM deployments d JOIN hosts h ON h.id=d.host_id JOIN certificates c ON c.id=d.certificate_id
 WHERE (?=0 OR d.id<?) ORDER BY d.id DESC LIMIT 50`, before, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExternalPath{}
	for rows.Next() {
		var item ExternalPath
		if err := rows.Scan(&item.ID, &item.HostID, &item.Host, &item.CertificateID, &item.Domain, &item.Chain, &item.Key, &item.Issuer, &item.Enabled); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
