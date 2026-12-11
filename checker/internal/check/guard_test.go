package check

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestIsPublicIP(t *testing.T) {
	cases := map[string]bool{
		"1.1.1.1":                true,
		"104.16.132.229":         true,
		"2606:4700::6810:84e5":   true,
		"127.0.0.1":              false,
		"10.0.0.5":               false,
		"172.16.3.4":             false,
		"192.168.1.1":            false,
		"169.254.169.254":        false, // AWS/GCP/Azure metadata
		"100.100.100.200":        false, // Alibaba metadata, CGNAT range
		"0.0.0.0":                false,
		"255.255.255.255":        false,
		"224.0.0.1":              false,
		"192.0.2.10":             false,
		"198.18.0.1":             false,
		"::1":                    false,
		"::":                     false,
		"fe80::1":                false,
		"fd00:ec2::254":          false, // AWS IMDS IPv6
		"::ffff:127.0.0.1":       false, // v4-mapped loopback
		"::ffff:169.254.169.254": false,
		"64:ff9b::a9fe:a9fe":     false, // NAT64 of 169.254.169.254
		"2002:7f00:1::":          false, // 6to4 of 127.0.0.1
		"::127.0.0.1":            false, // IPv4-compatible loopback
		"::a9fe:a9fe":            false, // IPv4-compatible 169.254.169.254
		"::ffff:0:a9fe:a9fe":     false, // SIIT 169.254.169.254
		"2001:db8::1":            false,
	}
	for s, want := range cases {
		if got := IsPublicIP(netip.MustParseAddr(s)); got != want {
			t.Errorf("IsPublicIP(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestParseTarget(t *testing.T) {
	g := &Guard{}
	ok := map[string]struct {
		host string
		port int
	}{
		"https://Example.com":           {"example.com", 443},
		"example.com":                   {"example.com", 443},
		"https://example.com:8443/path": {"example.com", 8443},
		"https://example.com./":         {"example.com", 443},
	}
	for in, want := range ok {
		h, p, err := g.ParseTarget(in)
		if err != nil || h != want.host || p != want.port {
			t.Errorf("ParseTarget(%q) = %q,%d,%v want %q,%d", in, h, p, err, want.host, want.port)
		}
	}
	invalid := []string{
		"", "http://example.com", "ftp://example.com", "https://user:pw@example.com",
		"https://[fe80::1%25en0]", "gopher://x", "https://example.com:99999",
	}
	for _, in := range invalid {
		if _, _, err := g.ParseTarget(in); !errors.Is(err, ErrInvalidURL) {
			t.Errorf("ParseTarget(%q) err = %v, want ErrInvalidURL", in, err)
		}
	}
	blocked := []string{
		"https://example.com:22", "https://example.com:80", "https://localhost",
		"https://foo.localhost", "https://metadata.google.internal", "https://printer.local",
	}
	for _, in := range blocked {
		if _, _, err := g.ParseTarget(in); !errors.Is(err, ErrBlocked) {
			t.Errorf("ParseTarget(%q) err = %v, want ErrBlocked", in, err)
		}
	}
}

func TestResolveBlocksPrivate(t *testing.T) {
	g := &Guard{}
	for _, in := range []string{
		"https://127.0.0.1", "https://10.1.2.3", "https://169.254.169.254",
		"https://[::1]", "https://[::ffff:7f00:1]", "https://0.0.0.0",
	} {
		if _, err := g.Resolve(context.Background(), in); !errors.Is(err, ErrBlocked) {
			t.Errorf("Resolve(%q) err = %v, want ErrBlocked", in, err)
		}
	}
	// Numeric host forms some resolvers turn into 127.0.0.1 must never pass.
	for _, in := range []string{"https://2130706433", "https://0x7f000001", "https://127.1"} {
		if tg, err := g.Resolve(context.Background(), in); err == nil {
			t.Errorf("Resolve(%q) = %v, want an error", in, tg.IPs)
		}
	}
}
