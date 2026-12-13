package caddy

import (
	"context"
	"strings"
	"testing"

	"ssl-center/internal/model"
)

func TestPublishFailureRecovery(t *testing.T) {
	for _, tc := range []string{"both-reloads-fail", "edited-during-validation", "baseline-write-fails"} {
		t.Run(tc, func(t *testing.T) {
			database, host, redactor := setupCaddyTest(t)
			tr := newMockTransport()
			nt := &mockNotifier{}
			mgr := NewManager(database, tr, nt, redactor)
			old := "example.test {\n respond 200\n}\n"
			tr.files[host.CaddyHostCaddyfile] = []byte(old)
			n := 0
			tr.execHandler = func(cmd string) (*model.ExecResult, error) {
				if strings.Contains(cmd, "docker inspect") {
					return &model.ExecResult{ExitCode: 0, Stdout: `[{"Type":"bind","Source":"/opt/caddy","Destination":"/etc/caddy","RW":true}]`}, nil
				}
				if strings.Contains(cmd, "caddy reload") {
					n++
					if tc == "both-reloads-fail" {
						return &model.ExecResult{ExitCode: 1, Stderr: "reload error"}, nil
					}
				}
				if strings.Contains(cmd, "caddy validate") {
					if tc == "edited-during-validation" {
						tr.files[host.CaddyHostCaddyfile] = []byte("editedByOther")
					}
					if tc == "baseline-write-fails" {
						database.Close()
					}
				}
				return &model.ExecResult{ExitCode: 0}, nil
			}
			resp, err := mgr.SaveCaddyfile(context.Background(), host.ID, model.SaveCaddyfileRequest{Content: "example.test {\n respond 204\n}\n", ExpectedSHA256: hashStr(old)}, "127.0.0.1")
			actual := string(tr.files[host.CaddyHostCaddyfile])
			switch tc {
			case "both-reloads-fail":
				if n != 2 || actual != old || (resp != nil && resp.RolledBack) {
					t.Errorf("failed reactivation must not report successful rollback: result=%+v reloads=%d err=%v", resp, n, err)
				}
			case "edited-during-validation":
				if n != 0 || err == nil || actual != "editedByOther" {
					t.Errorf("external edit overwritten: reloads=%d err=%v", n, err)
				}
			case "baseline-write-fails":
				if n != 0 || err == nil || actual != old {
					t.Errorf("published without snapshot: reloads=%d err=%v", n, err)
				}
			}
		})
	}
}

func TestLargeDiffKeepsUnchangedSuffix(t *testing.T) {
	a := make([]string, 1200)
	for i := range a {
		a[i] = "original"
	}
	b := append([]string{"insert"}, a...)
	changes := 0
	for _, op := range lcsDiff(a, b) {
		if op.kind != ' ' {
			changes++
		}
	}
	if changes != 1 {
		t.Fatalf("one insertion reported as %d changes", changes)
	}
}
