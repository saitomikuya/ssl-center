package acme

import (
	"testing"
	"time"

	"ssl-center/internal/model"
)

func TestRenewalBoundaryAndTimezones(t *testing.T) {
	at := time.Date(2026, 12, 13, 18, 59, 0, 0, time.UTC)
	east := time.FixedZone("CST", 8*3600)
	inspect := NextInspectTime(at, "03:00", east)
	if !inspect.Equal(at.Add(time.Minute)) || inspect.Day() != 14 || inspect.Hour() != 3 {
		t.Fatalf("inspect %v", inspect)
	}
	if next := NextInspectTime(inspect, "03:00", east); !next.Equal(inspect.AddDate(0, 0, 1)) {
		t.Fatalf("repeat %v", next)
	}
	for _, tc := range []struct{ lifetime, override, global, want int }{{90, 0, 30, 30}, {90, 88, 30, 88}, {6, 2, 30, 2}, {6, 0, 2, 2}, {90, 0, 0, 30}} {
		end := at.Add(time.Duration(tc.lifetime) * 24 * time.Hour)
		deadline := end.Add(-time.Duration(tc.want) * 24 * time.Hour)
		cert := model.Certificate{AutoRenew: true, RenewBeforeDays: tc.override, FingerprintSHA256: "test", NotBefore: &at, NotAfter: &end}
		if RenewalDue(&cert, tc.global, deadline.Add(-time.Second)) || !RenewalDue(&cert, tc.global, deadline.In(east)) || !RenewalDue(&cert, tc.global, end.Add(time.Second)) {
			t.Errorf("incorrect threshold %+v", tc)
		}
		cert.NeedsReview = true
		if RenewalDue(&cert, tc.global, end) {
			t.Fatal("unreviewed order retried")
		}
		cert.NeedsReview = false
		cert.AutoRenew = false
		if RenewalDue(&cert, tc.global, end) {
			t.Fatal("disabled order retried")
		}
	}
}

func TestEstimateNextOrder(t *testing.T) {
	east := time.FixedZone("CST", 8*3600)
	next := time.Date(2026, 12, 1, 3, 0, 0, 0, east)
	cert := model.Certificate{AutoRenew: true, FingerprintSHA256: "fixture"}
	for _, tc := range []struct {
		after time.Duration
		days  int
	}{{-time.Hour, 0}, {0, 0}, {time.Second, 1}, {24 * time.Hour, 1}, {60*24*time.Hour + time.Minute, 61}} {
		threshold := next.Add(tc.after).UTC()
		got := EstimateOrderAt(&cert, next, &threshold, "03:00", east)
		if got == nil || !got.Equal(next.AddDate(0, 0, tc.days)) {
			t.Errorf("offset %v yielded %v", tc.after, got)
		}
	}
	cert.NextRetryAt = &next
	if EstimateOrderAt(&cert, next, nil, "03:00", east) != nil {
		t.Fatal("retry presented as new order")
	}
}
