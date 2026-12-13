package acme

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"

	"ssl-center/internal/artifacts"
	"ssl-center/internal/db"
	"ssl-center/internal/model"
)

// EstimateOrderAt uses the same time zone and calendar-day schedule as the
// inspection loop. The renewal threshold can fall between two inspections.
func EstimateOrderAt(c *model.Certificate, next time.Time, threshold *time.Time, schedule string, loc *time.Location) *time.Time {
	if !c.AutoRenew || c.NeedsReview || c.Status == model.CertStatusIssuing || c.NextRetryAt != nil {
		return nil
	}
	if threshold != nil && c.FingerprintSHA256 != "" && threshold.After(next) {
		next = NextInspectTime(threshold.Add(-time.Nanosecond), schedule, loc)
	}
	return &next
}

// RenewalAdvice is explicitly requested by the operator and never creates an
// order, changes a local threshold or contacts a CA on a dashboard read.
type RenewalAdvice struct {
	Fingerprint  string     `json:"fingerprint"`
	Status       string     `json:"status"`
	Start        *time.Time `json:"start,omitempty"`
	End          *time.Time `json:"end,omitempty"`
	RetrySeconds int64      `json:"retry_seconds,omitempty"`
}

func (i *Issuer) RenewalAdvice(ctx context.Context, id int64) (RenewalAdvice, error) {
	i.db.Artifacts.RLock()
	cert, err := i.db.GetCertificate(ctx, id)
	if err != nil {
		i.db.Artifacts.RUnlock()
		return RenewalAdvice{}, err
	}
	chain, err := os.ReadFile(filepath.Join(artifacts.Dir(i.cfg, cert), "fullchain.pem"))
	i.db.Artifacts.RUnlock()
	if err != nil || cert.FingerprintSHA256 == "" {
		return RenewalAdvice{}, db.ErrNotFound
	}
	fingerprint, err := model.ParseLeafFingerprintSHA256(chain)
	if err != nil || fingerprint != cert.FingerprintSHA256 {
		return RenewalAdvice{}, db.ErrConflict
	}
	leaves, err := certcrypto.ParsePEMBundle(chain)
	if err != nil || len(leaves) == 0 {
		return RenewalAdvice{}, db.ErrConflict
	}
	advice := RenewalAdvice{Fingerprint: fingerprint, Status: "unavailable"}
	if len(leaves[0].AuthorityKeyId) == 0 {
		advice.Status = "unsupported"
		return advice, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ca, user, err := i.caSvc.LoadACMEUser(ctx, cert.CAAccountID)
	if err != nil {
		return advice, nil
	}
	directory, err := i.caSvc.directoryURL(ca.Provider, ca.Environment)
	if err != nil || ca.DirectoryURL != directory {
		return advice, nil
	}
	config := lego.NewConfig(user)
	config.CADirURL = directory
	client := http.Client{}
	if i.caSvc.httpClient != nil {
		client = *i.caSvc.httpClient
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	client.Transport = orderTransport{ctx: ctx, base: base}
	config.HTTPClient = &client
	ac, err := lego.NewClient(config)
	if err != nil {
		return advice, nil
	}
	info, err := ac.Certificate.GetRenewalInfo(certificate.RenewalInfoRequest{Cert: leaves[0]})
	if errors.Is(err, api.ErrNoARI) {
		advice.Status = "unsupported"
		return advice, nil
	}
	if err != nil {
		return advice, nil
	}
	start, end := info.SuggestedWindow.Start.UTC(), info.SuggestedWindow.End.UTC()
	if start.IsZero() || !start.Before(end) {
		return advice, nil
	}
	advice.Status, advice.Start, advice.End = "available", &start, &end
	advice.RetrySeconds = int64(info.RetryAfter / time.Second)
	return advice, nil
}
