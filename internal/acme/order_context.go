package acme

import (
	"context"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"
	"golang.org/x/net/publicsuffix"
)

// lego's DNS setters modify process globals. Set them once before any workers
// start. Recursive quorum verification has its own per-order configuration.
var initializeDNS = sync.OnceFunc(func() {
	_ = dns01.AddRecursiveNameservers(DefaultRecursiveResolvers)(nil)
	_ = dns01.AddDNSTimeout(5 * time.Second)(nil)
})

type orderTransport struct {
	ctx  context.Context
	base http.RoundTripper
}

func (t orderTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := t.ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(r.Context())
	stop := context.AfterFunc(t.ctx, cancel)
	finish := func() { stop(); cancel() }
	response, err := t.base.RoundTrip(r.Clone(ctx))
	if err != nil {
		finish()
		return nil, err
	}
	response.Body = &orderBody{ReadCloser: response.Body, finish: finish}
	return response, nil
}

type orderBody struct {
	io.ReadCloser
	finish func()
}

func (b *orderBody) Close() error { defer b.finish(); return b.ReadCloser.Close() }

func (i *Issuer) reserveZones(ctx context.Context, domains []string, override string) (func(), error) {
	zones := map[string]bool{}
	for _, domain := range domains {
		name := strings.TrimPrefix(domain, "*.")
		zone, err := publicsuffix.EffectiveTLDPlusOne(name)
		if err != nil {
			zone = name
		}
		if override != "" {
			zone = override
		}
		zones[zone] = true
	}
	keys := make([]string, 0, len(zones))
	for z := range zones {
		keys = append(keys, z)
	}
	sort.Strings(keys)
	releases := make([]func(), 0, len(keys))
	release := func() {
		for j := len(releases) - 1; j >= 0; j-- {
			releases[j]()
		}
	}
	for _, z := range keys {
		done, err := i.db.Operations.Acquire(ctx, "zone:"+z, 0, true)
		if err != nil {
			release()
			return nil, err
		}
		releases = append(releases, done)
	}
	return release, nil
}
