package deploy_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"ssl-center/internal/db"
	"ssl-center/internal/deploy"
	"ssl-center/internal/model"
)

// Only the second live install and the first undo write fail. Stage files,
// reads, restart and recovery operate on a real temporary directory.
type brokenPublication struct {
	*deploy.Transport
	chain, key string
	blockUndo  bool
}

func (b *brokenPublication) WriteFileAtomic(ctx context.Context, h *model.Host, p string, contents []byte, mode uint32) error {
	if p == b.key || (b.blockUndo && p == b.chain && bytes.Equal(contents, []byte("previous chain"))) {
		return errors.New("simulated transport interruption")
	}
	return b.Transport.WriteFileAtomic(ctx, h, p, contents, mode)
}

func TestRestoreIncompletePairAfterRestart(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		t.Run(fmt.Sprintf("undoBlocked=%t", blocked), func(t *testing.T) {
			ctx := context.Background()
			database, cipher, redactor := setupTestDBAndCrypto(t)
			cert := seedCertWithFiles(t, database, cipher, "rotate.example.test", nil, nil, "")
			host, err := database.GetLocalHost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			dep := &model.Deployment{HostID: host.ID, CertificateID: cert.ID, Template: model.DeployTemplateLocalDir, Enabled: true,
				Name: "local pair", FullchainPath: filepath.Join(dir, "chain"), PrivkeyPath: filepath.Join(dir, "key"), ReloadMode: model.ReloadModeNone}
			if _, err := database.CreateDeployment(ctx, dep); err != nil {
				t.Fatal(err)
			}
			for name, text := range map[string]string{"chain": "previous chain", "key": "previous key"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
			}
			tr := &brokenPublication{deploy.NewTransport(database, cipher, redactor, nil), dep.FullchainPath, dep.PrivkeyPath, blocked}
			engine := deploy.NewEngine(database, tr, nil, redactor, nil)
			entry, err := engine.DeployTarget(ctx, dep.ID, model.TriggerManual)
			if err == nil || entry == nil || entry.Status != "failed" {
				t.Fatalf("failure not recorded: %v", err)
			}
			current, err := database.GetDeployment(ctx, dep.ID)
			if err != nil || current.RecoveryPending != blocked {
				t.Fatalf("journal state %v %v", current, err)
			}
			if blocked {
				if err := database.DeleteCertificate(ctx, cert.ID); err == nil {
					t.Fatal("certificate removed while journal pending")
				}
				if err := database.DeleteDeployment(ctx, dep.ID); err == nil {
					t.Fatal("target removed while journal pending")
				}
				if err := database.UpdateDeployment(ctx, dep); !errors.Is(err, db.ErrPendingRecovery) {
					t.Fatalf("edited pending destination %v", err)
				}
				if err := database.CheckRecovery(ctx, host.ID, 0); !errors.Is(err, db.ErrPendingRecovery) {
					t.Fatalf("reload allowed %v", err)
				}
				dbPath := database.DBPath()
				if err := database.Close(); err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(dbPath)
				if err != nil || bytes.Contains(raw, []byte("previous key")) {
					t.Fatal("plaintext key in db")
				}
				next, err := db.Open(dbPath)
				if err != nil {
					t.Fatal(err)
				}
				defer next.Close()
				next.AttachCipher(cipher)
				if err := next.RecoverInterrupted(ctx); err != nil {
					t.Fatal(err)
				}
				migrated := deploy.NewEngine(next, deploy.NewTransport(next, cipher, redactor, nil), nil, redactor, nil)
				// An external edit must stop recovery. Put our own bytes back to retry.
				installed, err := os.ReadFile(dep.FullchainPath)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dep.FullchainPath, []byte("external edit"), 0644); err != nil {
					t.Fatal(err)
				}
				if err := migrated.RecoverTarget(ctx, dep.ID); err == nil {
					t.Fatal("overwrote third version")
				}
				if got, _ := os.ReadFile(dep.FullchainPath); string(got) != "external edit" {
					t.Fatal("lost third version")
				}
				if err := os.WriteFile(dep.FullchainPath, installed, 0644); err != nil {
					t.Fatal(err)
				}
				if err := migrated.RecoverTarget(ctx, dep.ID); err != nil {
					t.Fatal(err)
				}
				if err := next.CheckRecovery(ctx, host.ID, 0); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"chain", "key"} {
				got, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil || string(got) != "previous "+name {
					t.Errorf("did not restore %s: %v", name, err)
				}
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 2 {
				t.Errorf("stage cleanup failed: %v", err)
			}
		})
	}
}

func TestOnlyOneConcurrentCrossFieldBinding(t *testing.T) {
	ctx := context.Background()
	database, cipher, _ := setupTestDBAndCrypto(t)
	cert := seedCertWithFiles(t, database, cipher, "path.example.test", nil, nil, "")
	host, err := database.GetLocalHost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const n = 16
	start := make(chan struct{})
	done := make(chan error, n)
	for i := range n {
		go func() {
			<-start
			d := &model.Deployment{CertificateID: cert.ID, HostID: host.ID, Name: fmt.Sprintf("target-%d", i),
				FullchainPath: fmt.Sprintf("/test/c%d", i), PrivkeyPath: fmt.Sprintf("/test/k%d", i), IssuerPath: fmt.Sprintf("/test/i%d", i)}
			paths := []*string{&d.FullchainPath, &d.PrivkeyPath, &d.IssuerPath}
			*paths[i%3] = fmt.Sprintf("/test/sub%d/../shared", i)
			_, err := database.CreateDeployment(ctx, d)
			done <- err
		}()
	}
	close(start)
	var ok int
	for range n {
		err := <-done
		if err == nil {
			ok++
		} else if !errors.Is(err, db.ErrPathConflict) {
			t.Fatal(err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d conflicting bindings accepted", ok)
	}
}
