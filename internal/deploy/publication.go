package deploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"time"

	"ssl-center/internal/db"
	"ssl-center/internal/model"
)

// File paths are fixed by the consumer. Stage every replacement beside its
// destination and commit an encrypted undo record before changing any path.
type outputFile struct {
	Path     string
	Mode     uint32
	data     []byte
	Stage    string
	Exists   bool
	Previous []byte
	Digest   [32]byte
}
type publication struct {
	HostID       int64
	DeploymentID int64
	Files        []outputFile
	Reload       bool
}

func readOptional(ctx context.Context, tr model.RemoteTransport, h *model.Host, p string) ([]byte, bool, error) {
	b, err := tr.ReadFile(ctx, h, p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return b, err == nil, err
}

func (p *publication) stage(ctx context.Context, e *Engine, h *model.Host) error {
	for i := range p.Files {
		f := &p.Files[i]
		current, exists, err := readOptional(ctx, e.transport, h, f.Path)
		if err != nil {
			return fmt.Errorf("读取原文件 %s: %w", f.Path, err)
		}
		f.Previous = current
		f.Exists = exists
		f.Digest = sha256.Sum256(f.data)
		f.Stage = path.Join(path.Dir(f.Path), ".ssl-stage-"+randomHex(12))
	}
	if err := p.persist(ctx, e); err != nil {
		return err
	}
	for _, f := range p.Files {
		if err := e.transport.WriteFileAtomic(ctx, h, f.Stage, f.data, f.Mode); err != nil {
			return err
		}
		check, err := e.transport.ReadFile(ctx, h, f.Stage)
		if err != nil || !bytes.Equal(check, f.data) {
			return fmt.Errorf("暂存文件校验失败 %s", f.Path)
		}
	}
	return nil
}
func (p *publication) persist(ctx context.Context, e *Engine) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return e.db.SetRecovery(ctx, p.DeploymentID, string(raw))
}

func (p *publication) install(ctx context.Context, e *Engine, h *model.Host) error {
	for _, f := range p.Files {
		old, exists, err := readOptional(ctx, e.transport, h, f.Path)
		if err != nil || exists != f.Exists || !bytes.Equal(old, f.Previous) {
			return fmt.Errorf("检测到外部修改，停止替换 %s", f.Path)
		}
		if tr, ok := e.transport.(*Transport); ok {
			if err := tr.installStage(ctx, h, f.Stage, f.Path); err != nil {
				return err
			}
		} else if err := e.transport.WriteFileAtomic(ctx, h, f.Path, f.data, f.Mode); err != nil {
			return err
		}
	}
	for _, f := range p.Files {
		data, err := e.transport.ReadFile(ctx, h, f.Path)
		if err != nil || sha256.Sum256(data) != f.Digest {
			return fmt.Errorf("目标文件校验失败 %s", f.Path)
		}
	}
	return nil
}

func (t *Transport) installStage(ctx context.Context, h *model.Host, stage, target string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if isLocalHost(h) {
		return os.Rename(stage, target)
	}
	sc, release, err := t.acquireSFTP(ctx, h)
	if err != nil {
		return err
	}
	defer release()
	if err := sc.PosixRename(stage, target); err != nil {
		if !isUnsupportedSFTPOp(err) {
			return t.redactErr(err)
		}
		if _, statErr := sc.Lstat(target); !errors.Is(statErr, os.ErrNotExist) {
			return errors.New("SFTP server cannot safely replace an existing file (posix-rename required)")
		}
		return sc.Rename(stage, target)
	}
	return nil
}

func (p *publication) cleanup(ctx context.Context, e *Engine, h *model.Host) error {
	var result error
	for _, f := range p.Files {
		if f.Stage == "" {
			continue
		}
		if err := e.transport.RemoveFile(ctx, h, f.Stage); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}

// Only revert bytes that we put there. A third version means an independent
// edit and requires the operator's attention. Replaying this is idempotent.
func (p *publication) restore(ctx context.Context, e *Engine, c *model.Certificate, d *model.Deployment, h *model.Host) error {
	if p.HostID != h.ID || p.DeploymentID != d.ID || len(p.Files) < 2 {
		return errors.New("恢复记录与部署目标不匹配")
	}
	var result error
	for _, f := range p.Files {
		current, exists, err := readOptional(ctx, e.transport, h, f.Path)
		if err != nil {
			result = errors.Join(result, err)
			continue
		}
		if exists == f.Exists && bytes.Equal(current, f.Previous) {
			continue
		}
		if !exists || sha256.Sum256(current) != f.Digest {
			result = errors.Join(result, fmt.Errorf("外部版本冲突 %s", f.Path))
			continue
		}
		if f.Exists {
			err = e.transport.WriteFileAtomic(ctx, h, f.Path, f.Previous, f.Mode)
		} else {
			err = e.transport.RemoveFile(ctx, h, f.Path)
		}
		if err == nil {
			b, ok, checkErr := readOptional(ctx, e.transport, h, f.Path)
			if checkErr != nil || ok != f.Exists || !bytes.Equal(b, f.Previous) {
				err = fmt.Errorf("恢复后校验失败 %s", f.Path)
			}
		}
		result = errors.Join(result, err)
	}
	result = errors.Join(result, p.cleanup(ctx, e, h))
	if result != nil {
		return result
	}
	if p.Reload && p.Files[0].Exists && p.Files[1].Exists {
		if _, _, _, err := e.executeReload(ctx, c, d, h, p.Files[0].Path, p.Files[1].Path); err != nil {
			return fmt.Errorf("旧文件已恢复，运行状态待核实: %w", err)
		}
	}
	return e.db.SetRecovery(ctx, d.ID, "")
}

func (e *Engine) RecoverTarget(ctx context.Context, id int64) error {
	unlock, err := e.db.Operations.Acquire(ctx, "deployment", id, false)
	if err != nil {
		return err
	}
	defer unlock()
	dep, err := e.db.GetDeployment(ctx, id)
	if err != nil {
		return err
	}
	certLock, err := e.db.Operations.Acquire(ctx, "certificate", dep.CertificateID, false)
	if err != nil {
		return err
	}
	defer certLock()
	release, err := e.db.Operations.Acquire(ctx, "host", dep.HostID, false)
	if err != nil {
		return err
	}
	defer release()
	host, err := e.db.GetHost(ctx, dep.HostID)
	if err != nil {
		return err
	}
	cert, err := e.db.GetCertificate(ctx, dep.CertificateID)
	if err != nil {
		return err
	}
	record, err := e.db.Recovery(ctx, id)
	if err != nil {
		return err
	}
	var p publication
	if err := json.Unmarshal([]byte(record), &p); err != nil {
		return db.ErrConflict
	}
	recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	if err := model.WithTransportSession(recovery, e.transport, host, func(session context.Context) error { return p.restore(session, e, cert, dep, host) }); err != nil {
		return fmt.Errorf("恢复未完成: %s", e.redact(err.Error()))
	}
	return e.db.UpdateDeploymentStatus(recovery, dep.ID, "pending", "", "已恢复旧文件，请检查并重新推送", nil)
}
