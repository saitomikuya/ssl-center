package deploy

import (
	"context"
	"fmt"
	"os"
	"path"

	"ssl-center/internal/model"
)

// LockCaddyfile is a cooperative lock shared with other SSL Center instances.
// We never steal a lock left by a crash. Inspect the live file first.
func (t *Transport) LockCaddyfile(ctx context.Context, h *model.Host, file string) (func(), error) {
	name := path.Join(path.Dir(file), "."+path.Base(file)+".ssl-center.lock")
	if isLocalHost(h) {
		if err := os.Mkdir(name, 0700); err != nil {
			return nil, fmt.Errorf("无法获取配置锁 %s: %w", name, err)
		}
		return func() { _ = os.Remove(name) }, nil
	}
	sc, release, err := t.acquireSFTP(ctx, h)
	if err != nil {
		return nil, err
	}
	if err = sc.Mkdir(name); err != nil {
		release()
		return nil, fmt.Errorf("无法获取配置锁 %s: %w", name, err)
	}
	return func() { _ = sc.RemoveDirectory(name); release() }, nil
}
