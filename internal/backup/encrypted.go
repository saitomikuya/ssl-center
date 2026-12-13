package backup

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"filippo.io/age"

	"ssl-center/internal/model"
)

// The encrypted format is a standard age stream containing the existing
// tar.gz format. The password is never persisted or passed on a command line.
func (s *Service) Export(ctx context.Context, w io.Writer, password, ip string) error {
	release, err := s.db.Operations.Acquire(ctx, "archive", 0, false)
	if err != nil {
		return err
	}
	defer release()
	if password != "" {
		if len(password) < 10 || len(password) > 1024 {
			return &ValidationError{Message: "备份口令长度应为 10 至 1024 字节"}
		}
		recipient, err := age.NewScryptRecipient(password)
		if err != nil {
			return err
		}
		recipient.SetWorkFactor(16)
		enc, err := age.Encrypt(w, recipient)
		if err != nil {
			return err
		}
		if err := s.ExportBackup(ctx, enc); err != nil {
			return err
		}
		if err := enc.Close(); err != nil {
			return err
		}
	} else if err := s.ExportBackup(ctx, w); err != nil {
		return err
	}
	message := "已生成完整备份（未加密）"
	if password != "" {
		message = "已生成完整备份（口令加密）"
	}
	_, err = s.db.CreateAuditEvent(ctx, &model.AuditEvent{EventType: "system.backup_exported", Level: model.AuditLevelWarn, TargetType: "system", TargetName: "backup", Message: message, ActorIP: ip})
	return err
}

func (s *Service) Restore(ctx context.Context, r io.Reader, password, ip string) (*model.RestoreResult, error) {
	release, err := s.db.Operations.Acquire(ctx, "archive", 0, false)
	if err != nil {
		return nil, err
	}
	defer release()
	if password == "" {
		return s.RestoreBackup(ctx, r, DefaultMaxBackupBytes, ip)
	}
	invalid := &ValidationError{Message: "备份口令错误、文件未加密或备份已损坏"}
	if len(password) > 1024 {
		return nil, invalid
	}
	key, err := age.NewScryptIdentity(password)
	if err != nil {
		return nil, invalid
	}
	key.SetMaxWorkFactor(18)
	dec, err := age.Decrypt(r, key)
	if err != nil {
		return nil, invalid
	}
	// Authenticate the final chunk too, before a single database write.
	f, err := os.CreateTemp(s.cfg.TmpDir(), "decrypted-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(dec, DefaultMaxBackupBytes+1))
	if err != nil || n > DefaultMaxBackupBytes {
		return nil, invalid
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return s.RestoreBackup(ctx, f, DefaultMaxBackupBytes, ip)
}

func (s *Service) waitForTraffic(ctx context.Context) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(30 * time.Second)
	defer timeout.Stop()
	for !s.db.Traffic.TryLock() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout.C:
			return errors.New("maintenance operation already in progress: active jobs have not drained")
		case <-ticker.C:
		}
	}
	return nil
}
