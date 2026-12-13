package web

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"strings"
	"testing"
)

func TestDistFSContainsIndexHTML(t *testing.T) {
	dfs := DistFS()
	data, err := fs.ReadFile(dfs, "index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	if !strings.Contains(strings.ToLower(string(data)), "<html") {
		t.Fatalf("expected index.html to contain <html, got %q", string(data))
	}
}

func TestCompressedAssetsMatchFinalBundle(t *testing.T) {
	dist := DistFS()
	err := fs.WalkDir(dist, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(name, ".gz") {
			return err
		}
		packed, err := fs.ReadFile(dist, name)
		if err != nil {
			return err
		}
		plain, err := fs.ReadFile(dist, strings.TrimSuffix(name, ".gz"))
		if err != nil {
			return err
		}
		gz, err := gzip.NewReader(bytes.NewReader(packed))
		if err != nil {
			return err
		}
		defer gz.Close()
		actual, err := io.ReadAll(gz)
		if err != nil {
			return err
		}
		if !bytes.Equal(plain, actual) {
			t.Errorf("%s differs from the final build", name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
