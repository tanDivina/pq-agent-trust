package check

import (
	"context"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Network tests hit real public hosts. Skip with `go test -short` or
// PQCHECK_OFFLINE=1; they also skip themselves when DNS is unavailable.
//
// Host lists reflect what was observed on Dec 10 2026 (OpenSSL 3.6 s_client
// -groups X25519MLKEM768). Deployments change, so when OpenSSL 3.5+ is on PATH
// (or PQCHECK_OPENSSL points to it) each host is cross-checked against
// OpenSSL at test time, and a host whose status changed is skipped, not failed.
var (
	pqHosts      = []string{"cloudflare.com", "www.google.com"}
	classicHosts = []string{"github.com", "amazon.com"}
)

func online(t *testing.T) {
	t.Helper()
	if testing.Short() || os.Getenv("PQCHECK_OFFLINE") == "1" {
		t.Skip("network test skipped (-short or PQCHECK_OFFLINE=1)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := net.DefaultResolver.LookupHost(ctx, "cloudflare.com"); err != nil {
		t.Skip("network test skipped: no DNS")
	}
}

// opensslPQ returns (supported, true) when an OpenSSL 3.5+ binary can tell.
func opensslPQ(host string) (bool, bool) {
	bin := os.Getenv("PQCHECK_OPENSSL")
	if bin == "" {
		bin = "openssl"
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		return false, false
	}
	m := regexp.MustCompile(`OpenSSL (\d+)\.(\d+)`).FindStringSubmatch(string(out))
	if m == nil {
		return false, false
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	if maj < 3 || (maj == 3 && min < 5) {
		return false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "s_client", "-connect", host+":443", "-servername", host,
		"-groups", "X25519MLKEM768", "-brief")
	cmd.Stdin = strings.NewReader("")
	res, _ := cmd.CombinedOutput()
	return strings.Contains(string(res), "group: X25519MLKEM768"), true
}

func checkReal(t *testing.T, host string) *Report {
	t.Helper()
	c := &Checker{Guard: &Guard{}}
	r, err := c.Check(context.Background(), "https://"+host)
	if err != nil {
		t.Fatalf("%s: %v", host, err)
	}
	if !r.Reachable {
		t.Skipf("%s unreachable from here: %v", host, r.Errors)
	}
	return r
}

func TestRealPQHosts(t *testing.T) {
	online(t)
	for _, h := range pqHosts {
		t.Run(h, func(t *testing.T) {
			r := checkReal(t, h)
			if ossl, ok := opensslPQ(h); ok && !ossl {
				t.Skipf("%s no longer negotiates X25519MLKEM768 per OpenSSL; update pqHosts", h)
			}
			if !r.PQKeyExchange.Supported || r.PQKeyExchange.Group != "X25519MLKEM768" {
				t.Fatalf("%s: pq = %+v", h, r.PQKeyExchange)
			}
			if r.TLSVersion != "TLS 1.3" || !r.Certificate.Valid || r.ClassicalFallbackGroup == "" {
				t.Fatalf("%s: %+v", h, r)
			}
			t.Logf("%s score %d grade %s fallback %s", h, r.Score, r.Grade, r.ClassicalFallbackGroup)
		})
	}
}

func TestRealClassicalHosts(t *testing.T) {
	online(t)
	for _, h := range classicHosts {
		t.Run(h, func(t *testing.T) {
			r := checkReal(t, h)
			if ossl, ok := opensslPQ(h); ok && ossl {
				t.Skipf("%s now negotiates X25519MLKEM768 per OpenSSL; move it to pqHosts", h)
			}
			if r.PQKeyExchange.X25519MLKEM768 {
				t.Fatalf("%s: expected no X25519MLKEM768, got %+v", h, r.PQKeyExchange)
			}
			if r.ClassicalFallbackGroup == "" || r.TLSVersion == "" {
				t.Fatalf("%s: %+v", h, r)
			}
			t.Logf("%s score %d grade %s fallback %s", h, r.Score, r.Grade, r.ClassicalFallbackGroup)
		})
	}
}
