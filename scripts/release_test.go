// Package release runs the end-to-end checks before the release job builds
// the multi-platform images. Local Go tests need neither Docker nor Node.
package release

import (
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func releaseChecks(t *testing.T) {
	t.Helper()
	if testing.Short() || (os.Getenv("SSL_CENTER_RELEASE_TESTS") != "1" && os.Getenv("GITHUB_ACTIONS") != "true") {
		t.Skip("run with SSL_CENTER_RELEASE_TESTS=1 after building the UI")
	}
}

func run(t *testing.T, args ...string) {
	t.Helper()
	runFrom(t, "..", args...)
}

func runFrom(t *testing.T, directory string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), args[0], args[1:]...)
	cmd.Dir = directory
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", args[0], err, out)
	} else {
		t.Log(string(out))
	}
}

// TestBrowser uses the same production bundle as the Go tests. Keep all npm
// installs in the temporary test directory, outside the Docker build context.
func TestBrowser(t *testing.T) {
	releaseChecks(t)
	dir := t.TempDir()
	for _, name := range []string{"package.json", "package-lock.json"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	runFrom(t, dir, "npm", "ci", "--ignore-scripts", "--no-fund", "--no-audit")
	modules := filepath.Join(dir, "node_modules")
	t.Setenv("NODE_PATH", modules)
	if os.Getenv("BROWSER_PATH") == "" && os.Getenv("TEST_BROWSER") == "" {
		if chrome, err := exec.LookPath("google-chrome"); err == nil {
			t.Setenv("BROWSER_PATH", chrome)
		} else {
			t.Setenv("PLAYWRIGHT_BROWSERS_PATH", filepath.Join(dir, "browsers"))
			run(t, filepath.Join(modules, ".bin", "playwright"), "install", "chromium", "--only-shell")
		}
	}
	server := filepath.Join(dir, "server")
	run(t, "go", "build", "-o", server, "./cmd/server")
	run(t, "python3", "scripts/test-ui.py", server)
}

// TestImage checks a native build with disposable storage, without publishing
// it, logging in to a registry or sharing the host Docker socket with the app.
func TestImage(t *testing.T) {
	releaseChecks(t)
	var nonce [10]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	image := "ssl-center-smoke:" + hex.EncodeToString(nonce[:])
	checkContext(t)
	run(t, "docker", "build", "--tag", image, ".")
	defer func() {
		if err := exec.Command("docker", "image", "rm", image).Run(); err != nil {
			t.Logf("clean up smoke image: %v", err)
		}
	}()
	run(t, "python3", "scripts/test-image.py", "--image", image)
}

// Use the builder's own ignore rules, including parent-directory matches.
// This verifies actual build inputs without adding any files to the checkout.
func checkContext(t *testing.T) {
	t.Helper()
	dest := t.TempDir()
	cmd := exec.CommandContext(t.Context(), "docker", "build", "--file", "-", "--output", "type=local,dest="+dest, ".")
	cmd.Dir = ".."
	cmd.Stdin = strings.NewReader("FROM scratch\nCOPY . /\n")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("inspect Docker context: %v\n%s", err, output)
	}
	allowed := regexp.MustCompile(`^(go\.(mod|sum)|(cmd|internal)/.+\.go|internal/db/migrations/[^/]+\.sql|web/(package(-lock)?\.json|index\.html|[^/]+\.config\.(js|ts)|tsconfig[^/]*\.json|src/.+\.(css|vue|ts)|public/favicon\.svg))$`)
	count := 0
	err := fs.WalkDir(os.DirFS(dest), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() || strings.HasSuffix(path, "_test.go") || !allowed.MatchString(path) {
			t.Errorf("unexpected Docker build input: %s", path)
		}
		count++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"go.mod", "cmd/server/main.go", "internal/db/migrations/002_reliability.sql", "web/index.html", "web/src/App.vue"} {
		if _, err := os.Stat(filepath.Join(dest, input)); err != nil {
			t.Error(err)
		}
	}
	t.Logf("verified %d Docker inputs", count)
}
