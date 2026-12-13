package db

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"ssl-center/internal/model"
)

func reliabilityDB(t *testing.T) *DB {
	t.Helper()
	d, _ := openTestDB(t)
	_, err := d.sql.Exec(`INSERT INTO ca_accounts(name,provider,environment,email,directory_url,acme_key_enc) VALUES('local','letsencrypt','staging','ops@example.test','https://ca.example.test','');
    INSERT INTO dns_credentials(name,provider,config_enc) VALUES('local','cloudflare','');
    INSERT INTO certificates(domain,ca_account_id,dns_credential_id,status,updated_at) VALUES('example.test',1,1,'valid','2026-04-01 09:00:00');`)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestInterruptedOrderAndLegacyTimestamps(t *testing.T) {
	for _, tc := range []struct {
		stage, issued string
		review        bool
	}{
		{"save_cert", "", true},
		{"save_cert", "2026-04-02 08:59:59", true},
		{"save_cert", "2026-04-02 09:00:01", false},
		{"create_order", "", true},
		{"trigger_deploy", "2026-04-02 09:01:03", false},
	} {
		t.Run(tc.stage+tc.issued, func(t *testing.T) {
			d := reliabilityDB(t)
			ctx := t.Context()
			if _, err := d.sql.Exec("UPDATE certificates SET last_issued_at=nullif(?,'')", tc.issued); err != nil {
				t.Fatal(err)
			}
			if _, err := d.sql.Exec(`INSERT INTO cert_jobs(certificate_id,trigger_type,status,current_stage,started_at) VALUES(1,'manual','running',?,'2026-04-02 09:00:00.000000000')`, tc.stage); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if err := d.RecoverInterrupted(ctx); err != nil {
					t.Fatal(err)
				}
			}
			c, err := d.GetCertificate(ctx, 1)
			if err != nil || c.NeedsReview != tc.review {
				t.Fatalf("review mismatch: %v %v", c, err)
			}
			job, err := d.GetCertJob(ctx, 1)
			if err != nil || job.Status != "failed" || strings.Count(job.Logs, "任务中断") != 1 {
				t.Fatalf("job replay: %v %v", job, err)
			}
			if !c.NeedsReview {
				c.Status = model.CertStatusExpiring
				if !d.UpdateExpiration(ctx, c) {
					t.Fatal("legacy timestamp prevented expiration update")
				}
				if err := d.UpdateCertificateConfig(ctx, c, false); err != nil {
					t.Fatal(err)
				}
				if d.UpdateExpiration(ctx, c) {
					t.Fatal("stale expiration update accepted")
				}
			}
		})
	}
}

type appendingWriter struct {
	bytes.Buffer
	db    *DB
	ctx   context.Context
	calls int
}

func (w *appendingWriter) Write(b []byte) (int, error) {
	w.calls++
	if err := w.db.AppendCertJobLog(w.ctx, 1, "later\n"); err != nil {
		return 0, err
	}
	return w.Buffer.Write(b)
}

func TestLogWindowBoundariesAndChunkedExport(t *testing.T) {
	d := reliabilityDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	original := strings.Repeat("中文日志\n", 50000)
	if _, err := d.CreateCertJob(ctx, &model.CertJob{CertificateID: 1, TriggerType: "manual", Logs: original}); err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, 1, len(original) - 7, len(original), len(original) + 100} {
		j, start, err := d.CertJobWindow(ctx, 1, offset, true)
		if err != nil || len(j.Logs) > 64<<10 || !utf8.ValidString(j.Logs) || j.Logs != original[start:] {
			t.Fatalf("bad utf-8 tail at %d: %v", offset, err)
		}
	}
	size, err := d.CertLogSize(ctx, 1)
	if err != nil || size != int64(len(original)) {
		t.Fatalf("size=%d: %v", size, err)
	}
	out := &appendingWriter{ctx: ctx, db: d}
	if err := d.WriteCertLog(ctx, 1, size, out); err != nil {
		t.Fatal(err)
	}
	if out.calls < 2 || out.String() != original {
		t.Fatal("append altered the download in flight")
	}
}

func TestPruneRespectsActiveWorkAndRecoverySnapshots(t *testing.T) {
	d := reliabilityDB(t)
	_, err := d.sql.Exec(`INSERT INTO webhooks(name,url) VALUES('demo','https://example.test/');
    INSERT INTO webhook_deliveries(event_id,webhook_id,event_type,payload,status,created_at)
    VALUES ('1',1,'deploy.failed','','queued','2020-01-01'),('2',1,'deploy.failed','','failed','2020-01-01'),('3',1,'deploy.failed','','delivered','2020-01-01');
    INSERT INTO caddy_snapshots(host_id,version,content,sha256,action,reload_ok,publish_state) VALUES
    (1,1,'','','baseline',1,'success'),(1,2,'','','publish',0,'failed'),(1,3,'','','publish',1,'success'),
    (1,4,'','','publish',0,'unknown'),(1,5,'','','publish',0,'publishing'),(1,6,'','','publish',0,'failed');
    INSERT INTO settings(key,value) VALUES('snapshot_keep','1') ON CONFLICT(key) DO UPDATE SET value='1';`)
	if err != nil {
		t.Fatal(err)
	}
	result, err := d.PruneLogs(t.Context(), 30, 100)
	if err != nil || result.SnapshotsDeleted != 1 || result.DeliveriesDeleted != 2 || result.TotalDeleted != 3 {
		t.Fatalf("wrong counters: %+v %v", result, err)
	}
	var status, versions string
	if err := d.sql.QueryRow("SELECT status FROM webhook_deliveries").Scan(&status); err != nil || status != "queued" {
		t.Fatal("queued work removed", err)
	}
	if err := d.sql.QueryRow("SELECT group_concat(version,',') FROM (SELECT version FROM caddy_snapshots ORDER BY version)").Scan(&versions); err != nil || versions != "1,3,4,5,6" {
		t.Fatal("invalid snapshots remaining", versions, err)
	}
}
