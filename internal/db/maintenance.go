package db

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ssl-center/internal/model"
)

// PruneLogs enforces log retention by age (retentionDays) and row cap (maxRows)
// across cert_jobs, deploy_logs, and audit_events while skipping running jobs.
// It also runs a passive WAL checkpoint and conditionally runs VACUUM.
func (d *DB) PruneLogs(ctx context.Context, retentionDays, maxRows int) (*model.PruneResult, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	sqlDB, err := d.conn()
	if err != nil {
		return nil, err
	}

	res := &model.PruneResult{}
	// Each statement deletes at most 200 rows and returns SQLite's single
	// connection between batches so UI reads do not wait for the entire purge.
	batch := func(query string, count *int64, args ...any) error {
		for {
			r, err := sqlDB.ExecContext(ctx, query, args...)
			if err != nil {
				return err
			}
			n, err := r.RowsAffected()
			if err != nil {
				return err
			}
			if count != nil {
				*count += n
			}
			if n < 200 {
				return nil
			}
		}
	}
	for _, table := range []struct {
		name, stamp, condition string
		counter                *int64
	}{
		{"cert_jobs", "started_at", "status NOT IN ('running','pending')", &res.CertJobsDeleted},
		{"deploy_logs", "started_at", "status<>'running'", &res.DeployLogsDeleted},
		{"audit_events", "created_at", "1", &res.AuditEventsDeleted},
		{"webhook_deliveries", "created_at", "status IN ('failed','delivered')", &res.DeliveriesDeleted},
	} {
		base := fmt.Sprintf("DELETE FROM %s WHERE id IN (SELECT id FROM %s WHERE %s AND ", table.name, table.name, table.condition)
		if retentionDays > 0 {
			if err := batch(base+table.stamp+" < ? LIMIT 200)", table.counter, formatDBTime(time.Now().AddDate(0, 0, -retentionDays))); err != nil {
				return nil, err
			}
		}
		if maxRows > 0 {
			query := base + fmt.Sprintf("id NOT IN (SELECT id FROM %s ORDER BY %s DESC,id DESC LIMIT ?) LIMIT 200)", table.name, table.stamp)
			if err := batch(query, table.counter, maxRows); err != nil {
				return nil, err
			}
		}
	}
	res.TotalDeleted = res.CertJobsDeleted + res.DeployLogsDeleted + res.AuditEventsDeleted
	var keep int
	_ = sqlDB.QueryRowContext(ctx, "SELECT value FROM settings WHERE key='snapshot_keep'").Scan(&keep)
	if keep > 0 {
		if err := batch(`DELETE FROM caddy_snapshots WHERE id IN (
   SELECT id FROM (SELECT id,host_id,publish_state,row_number() OVER (PARTITION BY host_id ORDER BY version DESC) AS rn,
     max(CASE WHEN reload_ok=1 THEN id ELSE 0 END) OVER (PARTITION BY host_id) AS last_ok,
     max(CASE WHEN action='baseline' THEN id ELSE 0 END) OVER (PARTITION BY host_id) AS last_base FROM caddy_snapshots)
   WHERE rn>? AND id<>last_ok AND id<>last_base AND publish_state NOT IN ('publishing','unknown') LIMIT 200)`, &res.SnapshotsDeleted, keep); err != nil {
			return nil, err
		}
	}
	res.TotalDeleted += res.SnapshotsDeleted + res.DeliveriesDeleted
	if _, err := sqlDB.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)"); err != nil {
		return nil, err
	}
	var free, pages, size int64
	for name, out := range map[string]*int64{"freelist_count": &free, "page_count": &pages, "page_size": &size} {
		if err := sqlDB.QueryRowContext(ctx, "PRAGMA "+name).Scan(out); err != nil {
			return nil, err
		}
	}
	if free >= 256 && free*4 >= pages && availableBytes(filepath.Dir(d.path)) > pages*size*2 {
		var busy bool
		if err := sqlDB.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM cert_jobs WHERE status='running') OR EXISTS(SELECT 1 FROM deploy_logs WHERE status='running')").Scan(&busy); err != nil {
			return nil, err
		}
		if !busy {
			if _, err := sqlDB.ExecContext(ctx, "VACUUM"); err != nil {
				return nil, err
			}
			res.VacuumRan = true
		}
	}
	return res, nil
}

// ExportVacuumInto writes a consistent SQLite snapshot via VACUUM INTO to destDBPath,
// deletes all rows from `sessions` inside the exported file (preserving the live DB),
// and checkpoints the exported file cleanly.
func (d *DB) ExportVacuumInto(ctx context.Context, destDBPath string) error {
	d.mu.RLock()
	defer d.mu.RUnlock()

	sqlDB, err := d.conn()
	if err != nil {
		return err
	}

	_ = os.Remove(destDBPath)
	escaped := strings.ReplaceAll(destDBPath, "'", "''")
	if _, err := sqlDB.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s';", escaped)); err != nil {
		return fmt.Errorf("vacuum into %s: %w", destDBPath, err)
	}

	expDB, err := sql.Open("sqlite", destDBPath)
	if err != nil {
		return fmt.Errorf("open exported db: %w", err)
	}
	defer expDB.Close()

	if _, err := expDB.ExecContext(ctx, "DELETE FROM sessions;"); err != nil {
		return fmt.Errorf("clear sessions in exported db: %w", err)
	}
	if _, err := expDB.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE);"); err != nil {
		return fmt.Errorf("checkpoint exported db: %w", err)
	}
	return nil
}
