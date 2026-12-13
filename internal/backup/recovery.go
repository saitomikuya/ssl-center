package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"ssl-center/internal/artifacts"
	"ssl-center/internal/config"
	"ssl-center/internal/crypto"
	"ssl-center/internal/db"
)

const restoreMarker = ".restore-pending"

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func markRestore(cfg *config.Config, pre string) error {
	f, err := os.CreateTemp(cfg.DataDir, ".restore-mark-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(filepath.Base(pre)); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), filepath.Join(cfg.DataDir, restoreMarker)); err != nil {
		return err
	}
	return syncDir(cfg.DataDir)
}

func finishRestore(cfg *config.Config) error {
	if err := syncDir(cfg.DataDir); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(cfg.DataDir, restoreMarker)); err != nil {
		return err
	}
	return syncDir(cfg.DataDir)
}

// If the process stopped during a restore, replay the immutable old generation.
// This runs before opening SQLite or creating a new key. The marker is removed
// last, so another interruption simply repeats the recovery.
func RecoverRestore(cfg *config.Config) error {
	b, err := os.ReadFile(filepath.Join(cfg.DataDir, restoreMarker))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	name := string(b)
	if !strings.HasPrefix(name, "pre_restore_") || filepath.Base(name) != name {
		return errors.New("invalid restore journal")
	}
	old := &config.Config{DataDir: filepath.Join(cfg.DataDir, name)}
	if err := restoreFiles(cfg, old); err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(cfg.DBPath() + suffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := installFileAtomic(old.DBPath(), cfg.DBPath(), 0600); err != nil {
		return err
	}
	return finishRestore(cfg)
}

func restoreFiles(cfg, old *config.Config) error {
	tmp, err := os.MkdirTemp(cfg.TmpDir(), "rollback-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err = copyDir(old.CertsDir(), tmp); err != nil {
		return err
	}
	if err = installFileAtomic(old.MasterKeyPath(), cfg.MasterKeyPath(), 0600); err != nil {
		return err
	}
	if err = os.RemoveAll(cfg.CertsDir()); err != nil {
		return err
	}
	return os.Rename(tmp, cfg.CertsDir())
}

func (s *Service) prepareCandidate(ctx context.Context, stage string, cipher *crypto.Cipher) ([]string, error) {
	cfg := &config.Config{DataDir: stage}
	candidate, err := db.Open(cfg.DBPath())
	if err != nil {
		return nil, err
	}
	defer candidate.Close()
	candidate.AttachCipher(cipher)
	if err := candidate.ProtectExisting(ctx); err != nil {
		return nil, err
	}
	if err := candidate.DeleteAllSessions(ctx); err != nil {
		return nil, err
	}
	if err := candidate.RecoverInterrupted(ctx); err != nil {
		return nil, err
	}
	if err := candidate.QuarantineDeliveries(ctx); err != nil {
		return nil, err
	}
	if err := artifacts.Rebase(ctx, candidate, cfg, s.cfg, true); err != nil {
		return nil, err
	}
	if err := candidate.CheckIntegrity(ctx); err != nil {
		return nil, err
	}
	secrets, err := CollectAllSecrets(ctx, candidate, cipher)
	if err != nil {
		return nil, err
	}
	if err := candidate.Close(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.CertsDir(), 0700); err != nil {
		return nil, err
	}
	return secrets, nil
}

func (s *Service) switchGeneration(ctx context.Context, stage, preDir string, key []byte) error {
	cfg := s.cfg
	old := &config.Config{DataDir: preDir}
	if err := s.db.ExportVacuumInto(ctx, old.DBPath()); err != nil {
		return err
	}
	if err := copyFileWithMode(cfg.MasterKeyPath(), old.MasterKeyPath(), 0600); err != nil {
		return err
	}
	if err := copyDir(cfg.CertsDir(), old.CertsDir()); err != nil {
		return err
	}
	if err := syncDir(preDir); err != nil {
		return err
	}
	if err := markRestore(cfg, preDir); err != nil {
		return err
	}
	swapped := false
	install := func() error {
		if err := crypto.WriteMasterKeyAtomic(cfg.MasterKeyPath(), key); err != nil {
			return err
		}
		if err := os.Rename(cfg.CertsDir(), filepath.Join(stage, "prior-certs")); err != nil {
			return err
		}
		if err := os.Rename(filepath.Join(stage, "certs"), cfg.CertsDir()); err != nil {
			return err
		}
		if err := s.db.SwapDB(func(p string) error { return installFileAtomic(filepath.Join(stage, "app.db"), p, 0600) }); err != nil {
			return err
		}
		swapped = true
		if err := s.cipher.ReloadKey(key); err != nil {
			return err
		}
		return finishRestore(cfg)
	}
	if err := install(); err != nil {
		rollback := func() error {
			if err := restoreFiles(cfg, old); err != nil {
				return err
			}
			if swapped {
				if err := s.db.SwapDB(func(p string) error { return installFileAtomic(old.DBPath(), p, 0600) }); err != nil {
					return err
				}
				oldKey, err := os.ReadFile(old.MasterKeyPath())
				if err != nil {
					return err
				}
				defer crypto.ZeroBytes(oldKey)
				if err := s.cipher.ReloadKey(oldKey); err != nil {
					return err
				}
			}
			return finishRestore(cfg)
		}
		if rbErr := rollback(); rbErr != nil {
			s.db.BlockTraffic()
			return fmt.Errorf("恢复失败，已停用业务请求，请检查存储并重启以恢复上一版本: %v: %w", rbErr, err)
		}
		return fmt.Errorf("恢复失败，已还原上一版本: %w", err)
	}
	return nil
}
