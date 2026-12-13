package model

import (
	"slices"
	"strings"
	"testing"
)

func TestDomainValidationAndZoneBoundary(t *testing.T) {
	names, zone, err := ValidateNames("  示例。Example.Test． ", []string{"*.示例.EXAMPLE.test", "xn--fsq092h.example.test", "www.example.test", "", "WWW.Example.Test."}, " EXAMPLE.test. ")
	if err != nil || zone != "example.test" || !slices.Equal(names, []string{"xn--fsq092h.example.test", "*.xn--fsq092h.example.test", "www.example.test"}) {
		t.Fatalf("normalized %q %q: %v", names, zone, err)
	}
	for _, name := range []string{"*.", "example", "*.example", "a.*.test", "foo..test", "*.*.example.test", "bad_name.test", "-bad.test", "bad.test-", "https://a.test", "127.0.0.1", "127.1", "123.456", "server.123", "[::1]", strings.Repeat("a", 64) + ".test"} {
		if _, err := DNSName(name, true); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	if _, _, err := ValidateNames("example.test", []string{"notexample.test"}, "example.test"); err == nil {
		t.Error("accepted SAN outside zone")
	}
	if _, _, err := ValidateNames("example.test", nil, "*.example.test"); err == nil {
		t.Error("wildcard Zone accepted")
	}
}
