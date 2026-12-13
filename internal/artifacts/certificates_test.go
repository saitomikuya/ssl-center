package artifacts

import (
	"os"
	"path/filepath"
	"testing"

	"ssl-center/internal/config"
	"ssl-center/internal/model"
)

func TestCollectStaysInManagedDirectories(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	root := cfg.CertDir(1)
	for _, v := range []string{"", "v-1", "v-2", "manual"} {
		dir := filepath.Join(root, v)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"privkey.pem", "notes"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("sample"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Symlink(filepath.Join(root, "manual"), filepath.Join(root, "v-3")); err != nil {
		t.Fatal(err)
	}
	cert := &model.Certificate{ID: 1, CertDir: "/old/cert_1/v-2"}
	if err := Collect(cfg, cert); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"privkey.pem", "v-1/privkey.pem"} {
		if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatal("left stale file", name)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "v-2/privkey.pem")); err != nil {
		t.Fatal("removed current version")
	}
	if err := Remove(cfg, 1); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"notes", "v-1/notes", "v-2/notes", "manual/privkey.pem", "v-3/privkey.pem"} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Fatal("removed unmanaged file", name)
		}
	}
	if err := os.Symlink(filepath.Join(root, "manual"), cfg.CertDir(2)); err != nil {
		t.Fatal(err)
	}
	if err := Remove(cfg, 2); err == nil {
		t.Fatal("followed certificate directory symlink")
	}
	if _, err := os.Stat(filepath.Join(root, "manual/privkey.pem")); err != nil {
		t.Fatal("removed external file")
	}
}
