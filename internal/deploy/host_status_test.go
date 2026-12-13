package deploy_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"ssl-center/internal/api"
	"ssl-center/internal/deploy"
	"ssl-center/internal/model"
)

func TestStatusRefreshUsesOnePinnedConnection(t *testing.T) {
	ctx := t.Context()
	database, cipher, redactor := setupTestDBAndCrypto(t)
	key, pub := generateClientSSHKeyPair(t, "")
	srv := newMockSSHServer(t, pub, "")
	tr := deploy.NewTransport(database, cipher, redactor, nil)
	h := createSSHTestHost(t, database, cipher, srv, model.HostAuthKey, key, "", "", model.HostKeyPolicyTOFU, srv.HostFingerprint())
	handler := api.NewHostHandler(database, cipher, redactor, tr)
	mux := chi.NewRouter()
	mux.Post("/hosts/{id}/refresh-status", handler.RefreshStatus)
	mux.Get("/hosts", handler.ListHosts)
	path := fmt.Sprintf("/hosts/%d/refresh-status", h.ID)
	refresh := func() *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, path, nil))
		return rr
	}
	if rr := refresh(); rr.Code != 200 || srv.ConnCount() != 0 {
		t.Fatalf("first use requires a manual test: %d", rr.Code)
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := database.UpdateHostCheckResult(ctx, h.ID, true, "old", "running", old); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	started := make(chan struct{}, 1)
	srv.SetExecHandler(func(cmd string, _ []byte) (string, string, int) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return "running\n", "", 0
	})
	const requests = 8
	results := make(chan *httptest.ResponseRecorder, requests)
	for i := 0; i < requests; i++ {
		go func() { results <- refresh() }()
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("refresh did not start")
	}
	// Fetching the host list must never wait for an SSH command or start one.
	list := make(chan int, 1)
	go func() {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/hosts", nil))
		list <- rr.Code
	}()
	select {
	case code := <-list:
		if code != 200 {
			t.Fatal(code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("host list blocked behind a network check")
	}
	unblock()
	for i := 0; i < requests; i++ {
		rr := <-results
		var response struct {
			Data model.HostDTO `json:"data"`
		}
		if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &response) != nil {
			t.Fatalf("bad response: %d", rr.Code)
		}
		got := response.Data
		if got.LastCheckAt == nil || !got.LastCheckAt.After(old) || !got.CanRefreshStatus || got.CaddyStatus != "running" || got.LastCheckOK == nil || !*got.LastCheckOK {
			t.Fatalf("unexpected refresh: %+v", got)
		}
	}
	if rr := refresh(); rr.Code != 200 {
		t.Fatal(rr.Code)
	}
	cmds := srv.ExecutedCommands()
	if srv.ConnCount() != 1 || len(cmds) != 1 || !strings.Contains(cmds[0], "{{.State.Status}}") {
		t.Fatalf("expected one state-only read, got %d connections and %v", srv.ConnCount(), cmds)
	}

	if err := database.UpdateHostCheckResult(ctx, h.ID, true, "old", "running", old); err != nil {
		t.Fatal(err)
	}
	srv.RotateHostKey()
	if rr := refresh(); rr.Code != 200 {
		t.Fatal(rr.Code)
	}
	got, err := database.GetHost(ctx, h.ID)
	if err != nil || got.LastCheckOK == nil || *got.LastCheckOK || got.HostKeyFingerprint != h.HostKeyFingerprint || got.CaddyStatus != "unknown" || len(srv.ExecutedCommands()) != 1 {
		t.Fatalf("host key mismatch must not run commands, change trust or keep an online state: %v", err)
	}
}

func TestStatusRefreshCannotRestoreOldConfiguration(t *testing.T) {
	ctx := t.Context()
	database, cipher, redactor := setupTestDBAndCrypto(t)
	key, pub := generateClientSSHKeyPair(t, "")
	srv := newMockSSHServer(t, pub, "")
	tr := deploy.NewTransport(database, cipher, redactor, nil)
	h := createSSHTestHost(t, database, cipher, srv, model.HostAuthKey, key, "", "", model.HostKeyPolicyTOFU, srv.HostFingerprint())
	handler := api.NewHostHandler(database, cipher, redactor, tr)
	mux := chi.NewRouter()
	mux.Post("/hosts/{id}/refresh-status", handler.RefreshStatus)
	for _, action := range []string{"rename", "switch container", "reset key"} {
		t.Run(action, func(t *testing.T) {
			old := time.Now().Add(-25 * time.Hour)
			if err := database.UpdateHostCheckResult(ctx, h.ID, true, "before", "running", old); err != nil {
				t.Fatal(err)
			}
			started := make(chan struct{}, 1)
			release := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			srv.SetExecHandler(func(cmd string, _ []byte) (string, string, int) {
				started <- struct{}{}
				<-release
				return "exited\n", "", 0
			})
			done := make(chan int, 1)
			go func() {
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, fmt.Sprintf("/hosts/%d/refresh-status", h.ID), nil))
				done <- rr.Code
			}()
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("refresh did not start")
			}
			current, err := database.GetHost(ctx, h.ID)
			if err != nil {
				t.Fatal(err)
			}
			if action == "reset key" {
				err = database.UpdateHostKeyFingerprint(ctx, h.ID, "")
			} else {
				if action == "rename" {
					current.Name = "renamed"
				} else {
					current.CaddyContainer = "other"
				}
				err = database.UpdateHost(ctx, current)
			}
			if err != nil {
				t.Fatal(err)
			}
			unblock()
			if code := <-done; code != 200 {
				t.Fatal(code)
			}
			got, err := database.GetHost(ctx, h.ID)
			if err != nil {
				t.Fatal(err)
			}
			if action == "rename" {
				if got.Name != "renamed" || got.LastCheckMsg != "before" || got.CaddyStatus != "running" {
					t.Fatal("rename lost the previous result")
				}
			} else if got.LastCheckAt != nil || got.LastCheckOK != nil || got.LastCheckMsg != "" || got.CaddyStatus != "unknown" || got.CanRefreshStatus() {
				t.Fatal("a late result described an obsolete target")
			}
			if action == "reset key" && got.HostKeyFingerprint != "" {
				t.Fatal("key was pinned again")
			}
		})
	}
}

func TestBackgroundStatusRequiresKnownTarget(t *testing.T) {
	now := time.Now()
	ok := true
	tr := deploy.NewTransport(nil, nil, nil, nil)
	for _, test := range []struct{ policy, fp string }{{"insecure", "known"}, {"strict", ""}, {"tofu", ""}, {"", "known"}} {
		host := model.Host{Mode: "ssh", LastCheckAt: &now, LastCheckOK: &ok, HostKeyPolicy: test.policy, HostKeyFingerprint: test.fp}
		if host.CanRefreshStatus() || tr.CheckHostStatus(context.Background(), &host).OK {
			t.Errorf("unexpected automatic check for %q %q", test.policy, test.fp)
		}
	}
	host := model.Host{IsLocal: true, Mode: "local", LastCheckAt: &now, LastCheckOK: &ok}
	if got := tr.CheckHostStatus(context.Background(), &host); !got.OK || got.CaddyStatus != "unknown" {
		t.Fatalf("local without Caddy: %+v", got)
	}
}
