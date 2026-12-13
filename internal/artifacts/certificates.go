// Package artifacts owns the on-disk layout of issued certificates. The
// database is the commit point. Never use a directory from a different volume.
package artifacts

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"ssl-center/internal/config"
	"ssl-center/internal/db"
	"ssl-center/internal/model"
)

var versionName = regexp.MustCompile(`^v-[0-9]{1,20}$`)

func Dir(cfg *config.Config, c *model.Certificate) string {
	root := cfg.CertDir(c.ID)
	if v := filepath.Base(c.CertDir); versionName.MatchString(v) {
		return filepath.Join(root, v)
	}
	return root // v1 layout
}

func Validate(chain, key []byte, expected string) (string, error) {
	if _, err := tls.X509KeyPair(chain, key); err != nil {
		return "", fmt.Errorf("certificate/key mismatch: %w", err)
	}
	fp, err := model.ParseLeafFingerprintSHA256(chain)
	if err != nil {
		return "", err
	}
	if expected != "" && !strings.EqualFold(expected, fp) {
		return "", errors.New("certificate fingerprint does not match the selected version")
	}
	return fp, nil
}

func Read(dir, expected string) (chain, key, issuer []byte, err error) {
	if expected == "" {
		err = errors.New("certificate has no committed version")
		return
	}
	if chain, err = os.ReadFile(filepath.Join(dir, "fullchain.pem")); err != nil {
		return
	}
	if key, err = os.ReadFile(filepath.Join(dir, "privkey.pem")); err != nil {
		return
	}
	if issuer, err = os.ReadFile(filepath.Join(dir, "issuer.pem")); err != nil && !os.IsNotExist(err) {
		return
	}
	_, err = Validate(chain, key, expected)
	return
}

// Finalize syncs the version and parent before the DB switches to it.
func Finalize(dir string) error {
	for _, name := range []string{dir, filepath.Dir(dir), filepath.Dir(filepath.Dir(dir))} {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		err = f.Sync()
		_ = f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// Rebase validates all issued artifacts without consulting absolute paths in
// the archive. Source may be a private staging tree. Destination is the live one.
func Rebase(ctx context.Context, d *db.DB, source, destination *config.Config, strict bool) error {
	certs, err := d.ListCertificates(ctx)
	if err != nil {
		return err
	}
	for _, c := range certs {
		if c.FingerprintSHA256 != "" {
			if _, _, _, err := Read(Dir(source, &c), c.FingerprintSHA256); err != nil {
				if strict {
					return fmt.Errorf("certificate %d: %w", c.ID, err)
				}
				if err := d.MarkCertificateReview(ctx, c.ID, "证书文件缺失或与已签发版本不一致，请先核实"); err != nil {
					return err
				}
			}
		}
		dir := Dir(destination, &c)
		if dir != c.CertDir {
			if err := d.SetCertificateDir(ctx, c.ID, dir); err != nil {
				return err
			}
		}
	}
	return nil
}

// Remove only the three generated files, never an unknown file, symlink or
// subdirectory. A nonempty directory with other files belongs to the operator.
func cleanFiles(dir string) error {
	for _, name := range []string{"fullchain.pem", "privkey.pem", "issuer.pem"} {
		p := filepath.Join(dir, name)
		info, err := os.Lstat(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	remaining, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(remaining) == 0 {
		return os.Remove(dir)
	}
	return nil
}

func collectVersions(root, active string) error {
	info, err := os.Lstat(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("expected a directory for managed certificate: %s", root)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		p := filepath.Join(root, e.Name())
		if e.IsDir() && versionName.MatchString(e.Name()) && p != active {
			if err := cleanFiles(p); err != nil {
				return err
			}
		}
	}
	if root != active {
		return cleanFiles(root)
	}
	return nil
}

func Collect(cfg *config.Config, c *model.Certificate) error {
	return collectVersions(cfg.CertDir(c.ID), Dir(cfg, c))
}

func Remove(cfg *config.Config, id int64) error {
	if id <= 0 {
		return errors.New("missing certificate ID")
	}
	return collectVersions(cfg.CertDir(id), "")
}

func CollectOrphans(ctx context.Context, d *db.DB, cfg *config.Config) error {
	entries, err := os.ReadDir(cfg.CertsDir())
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "cert_") {
			continue
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(e.Name(), "cert_"), 10, 64)
		if err != nil || id <= 0 || filepath.Base(cfg.CertDir(id)) != e.Name() {
			continue
		}
		c, err := d.GetCertificate(ctx, id)
		if errors.Is(err, db.ErrNotFound) || (err == nil && c.FingerprintSHA256 == "" && c.Status == model.CertStatusPending && !c.NeedsReview) {
			if err := Remove(cfg, id); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if c.NeedsReview || c.FingerprintSHA256 == "" {
			continue
		}
		if err = Collect(cfg, c); err != nil {
			return err
		}
	}
	return nil
}
