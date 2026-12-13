package model

import (
	"fmt"
	"net"
	"strings"

	"golang.org/x/net/idna"
)

func DNSName(raw string, wildcard bool) (string, error) {
	name := NormalizeDomain(strings.Map(func(r rune) rune {
		switch r {
		case '。', '．', '｡':
			return '.'
		}
		return r
	}, raw))
	prefix := ""
	if wildcard && strings.HasPrefix(name, "*.") {
		name = strings.TrimPrefix(name, "*.")
		prefix = "*."
	}
	ascii, err := idna.Lookup.ToASCII(name)
	// Numeric top-level labels are interpreted as IPv4 by browser URL parsers.
	tld := ascii[strings.LastIndexByte(ascii, '.')+1:]
	if err != nil || len(ascii)+len(prefix) > 253 || net.ParseIP(ascii) != nil || !strings.Contains(ascii, ".") || strings.Trim(tld, "0123456789") == "" {
		return "", fmt.Errorf("无效的 DNS 域名 %q", raw)
	}
	for _, part := range strings.Split(ascii, ".") {
		if len(part) == 0 || len(part) > 63 {
			return "", fmt.Errorf("无效的 DNS 域名 %q", raw)
		}
	}
	return prefix + strings.ToLower(ascii), nil
}

// ValidateNames returns the exact ACME names, with the primary first.
func ValidateNames(primary string, sans []string, zone string) ([]string, string, error) {
	var err error
	if strings.TrimSpace(zone) != "" {
		if zone, err = DNSName(zone, false); err != nil {
			return nil, "", fmt.Errorf("Zone: %w", err)
		}
	} else {
		zone = ""
	}
	names := []string{}
	seen := map[string]bool{}
	for i, raw := range append([]string{primary}, sans...) {
		if i > 0 && strings.TrimSpace(raw) == "" {
			continue
		}
		name, err := DNSName(raw, true)
		if err != nil {
			return nil, "", err
		}
		base := strings.TrimPrefix(name, "*.")
		if zone != "" && base != zone && !strings.HasSuffix(base, "."+zone) {
			return nil, "", fmt.Errorf("%s 不属于指定的 Zone %s", name, zone)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	if len(names) > 100 {
		return nil, "", fmt.Errorf("每张证书最多包含 100 个域名")
	}
	return names, zone, nil
}
