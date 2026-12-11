package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type srvOpts struct {
	groups         []tls.CurveID
	minVer, maxVer uint16
	files          map[string]string // path -> JSON body
	hsts           bool
}

// localServer starts an HTTPS test server and a Checker allowed to reach it.
func localServer(t *testing.T, o srvOpts) (*httptest.Server, *Checker) {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o.hsts {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		if body, ok := o.files[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			_, _ = io.WriteString(w, body)
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/shop/" {
			_, _ = io.WriteString(w, "home")
			return
		}
		http.NotFound(w, r)
	})
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{CurvePreferences: o.groups, MinVersion: o.minVer, MaxVersion: o.maxVer}
	s.Config.ErrorLog = log.New(io.Discard, "", 0) // expected handshake failures
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return s, &Checker{Guard: &Guard{AllowPrivate: true}, RootCAs: pool}
}

const hybridCard = `{"type":"pq-agent-card/v1","name":"Test Agent","proof":{"alg":"hybrid-ed25519-mldsa65","kid":"k1","created":"2026-12-10T00:00:00Z","expires":"2027-01-09T00:00:00Z","sigEd25519":"AAAA","sigMlDsa65":"BBBB"}}`

func probe(r *Report, g string) Probe {
	for _, p := range r.Probes {
		if p.Group == g {
			return p
		}
	}
	return Probe{}
}

func TestLocalPQServer(t *testing.T) {
	s, c := localServer(t, srvOpts{hsts: true, files: map[string]string{
		"/.well-known/pq-agent-card.json": hybridCard,
		"/agent-manifest.json":            `{"name":"x"}`,
	}})
	r, err := c.Check(context.Background(), s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if r.Schema != Schema || r.Target.IP != "127.0.0.1" || r.Host != "127.0.0.1" {
		t.Fatalf("header %+v %+v", r.Schema, r.Target)
	}
	if !r.PQKeyExchange.Supported || !r.PQKeyExchange.X25519MLKEM768 || r.PQKeyExchange.Group != "X25519MLKEM768" {
		t.Fatalf("pq = %+v", r.PQKeyExchange)
	}
	if !probe(r, "X25519MLKEM768").Supported || !probe(r, "X25519").Supported {
		t.Fatalf("probes = %+v", r.Probes)
	}
	if r.TLS.Version != "TLS 1.3" || r.TLS.NegotiatedGroup != "X25519MLKEM768" || r.TLS.GroupID != 4588 || !r.TLS.PQKeyExchange || r.TLS.ALPN != "h2" {
		t.Fatalf("tls = %+v", r.TLS)
	}
	// The fallback group is the server's choice (Go 1.27 servers prefer P-384).
	if r.ClassicalFallbackGroup == "" || IsPQGroupName(r.ClassicalFallbackGroup) {
		t.Fatalf("fallback %s", r.ClassicalFallbackGroup)
	}
	if r.Legacy.TLS10 || r.Legacy.TLS11 || !r.Legacy.TLS12 {
		t.Fatalf("legacy %+v", r.Legacy)
	}
	if !r.Certificate.Valid || r.Certificate.KeyBits == 0 || r.Certificate.ChainLength != 1 || r.Certificate.SigAlg == "" {
		t.Fatalf("cert = %+v", r.Certificate)
	}
	if !r.HTTP.HSTS || r.HTTP.HSTSMaxAge != 31536000 {
		t.Fatalf("http %+v", r.HTTP)
	}
	if r.AgentArtifacts.PQCard.Status != 200 || r.AgentArtifacts.AgentManifest.Status != 200 || r.AgentArtifacts.AgentManifest.CORS != "*" || r.AgentArtifacts.A2ACard.Status != 404 {
		t.Fatalf("artifacts %+v", r.AgentArtifacts)
	}
	if !r.AgentCard.Found || r.AgentCard.Kind != "pq-agent-card" || r.AgentCard.Level != CardPQHybridClaimed || r.AgentCard.Name != "Test Agent" || r.AgentCard.Verified {
		t.Fatalf("card = %+v", r.AgentCard)
	}
	if r.Grade != "pq-ready" || r.Score != 100 {
		t.Fatalf("grade %s score %d %+v", r.Grade, r.Score, r.ScoreBreakdown)
	}
	if r.Findings[0].Severity == "fail" {
		t.Fatalf("unexpected failure finding %+v", r.Findings[0])
	}
}

func TestLocalClassicalServer(t *testing.T) {
	s, c := localServer(t, srvOpts{groups: []tls.CurveID{tls.X25519, tls.CurveP256}})
	r, err := c.Check(context.Background(), s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if r.PQKeyExchange.Supported || probe(r, "X25519MLKEM768").Supported || probe(r, "X25519MLKEM768").Error == "" {
		t.Fatalf("pq = %+v probes %+v", r.PQKeyExchange, r.Probes)
	}
	if r.TLS.NegotiatedGroup != "X25519" || r.ClassicalFallbackGroup != "X25519" || r.TLSVersion != "TLS 1.3" {
		t.Fatalf("tls %+v fallback %s", r.TLS, r.ClassicalFallbackGroup)
	}
	if r.AgentCard.Found || r.AgentCard.Level != CardNone {
		t.Fatalf("card = %+v", r.AgentCard)
	}
	// 0 + 20 (TLS 1.3) + 10 (no legacy) + 0 (no HSTS)
	if r.Grade != "classical" || r.Score != 30 || r.Findings[0].ID != "kex-pq" || len(r.Recommendations) == 0 {
		t.Fatalf("grade %s score %d findings %+v", r.Grade, r.Score, r.Findings)
	}
}

func TestLocalOtherPQGroupHRR(t *testing.T) {
	s, c := localServer(t, srvOpts{groups: []tls.CurveID{tls.SecP256r1MLKEM768, tls.CurveP256}})
	r, err := c.Check(context.Background(), s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !r.PQKeyExchange.Supported || r.PQKeyExchange.X25519MLKEM768 || r.PQKeyExchange.Group != "SecP256r1MLKEM768" {
		t.Fatalf("pq = %+v", r.PQKeyExchange)
	}
	if r.ClassicalFallbackGroup != "secp256r1" {
		t.Fatalf("fallback %s", r.ClassicalFallbackGroup)
	}
	// A modern client sends X25519MLKEM768 + X25519 shares; the server must ask again.
	if !r.TLS.HelloRetryRequest || r.TLS.NegotiatedGroup != "SecP256r1MLKEM768" {
		t.Fatalf("tls %+v", r.TLS)
	}
	if r.Grade != "pq-partial" || r.Score != 45+20+10 {
		t.Fatalf("grade %s score %d", r.Grade, r.Score)
	}
}

func TestLocalTLS12Only(t *testing.T) {
	s, c := localServer(t, srvOpts{maxVer: tls.VersionTLS12, files: map[string]string{
		"/.well-known/agent-card.json": `{"name":"a2a"}`,
	}})
	r, err := c.Check(context.Background(), s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if r.PQKeyExchange.Supported || r.TLSVersion != "TLS 1.2" || r.Grade != "classical" {
		t.Fatalf("pq %+v tls %s grade %s", r.PQKeyExchange, r.TLSVersion, r.Grade)
	}
	if r.AgentCard.Kind != "a2a-agent-card" || r.AgentCard.Level != CardUnsigned {
		t.Fatalf("card %+v", r.AgentCard)
	}
}

func TestLocalLegacyTLS(t *testing.T) {
	t.Setenv("GODEBUG", "tls10server=1")
	s, c := localServer(t, srvOpts{minVer: tls.VersionTLS10})
	r, err := c.Check(context.Background(), s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Legacy.TLS10 && !r.Legacy.TLS11 {
		t.Skipf("Go server would not negotiate TLS 1.0/1.1 here: %+v", r.Probes)
	}
	if r.Grade != "pq-partial" || r.ScoreBreakdown[2].Points != 0 {
		t.Fatalf("grade %s breakdown %+v", r.Grade, r.ScoreBreakdown)
	}
}

func TestManifestPointerOnSubpath(t *testing.T) {
	s, c := localServer(t, srvOpts{files: map[string]string{
		"/shop/agent-manifest.json": `{"pq_trust":{"version":1,"card":"./keys/card.json"}}`,
		"/shop/keys/card.json":      hybridCard,
	}})
	r, err := c.Check(context.Background(), s.URL+"/shop/")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(r.AgentArtifacts.AgentManifest.URL, "/shop/agent-manifest.json") ||
		!strings.HasSuffix(r.AgentCard.URL, "/shop/keys/card.json") || r.AgentCard.Level != CardPQHybridClaimed {
		t.Fatalf("artifacts %+v card %+v", r.AgentArtifacts, r.AgentCard)
	}
}

func TestManifestPointerOtherOriginIgnored(t *testing.T) {
	if p := manifestCardPointer([]byte(`{"pq_trust":{"card":"https://evil.example/c.json"}}`), "https://a.example/agent-manifest.json", "https://a.example"); p != "" {
		t.Fatalf("followed cross-origin pointer %s", p)
	}
}

func TestUnreachable(t *testing.T) {
	s, c := localServer(t, srvOpts{})
	u := s.URL
	s.Close()
	r, err := c.Check(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	if r.Reachable || r.Score != 0 || r.Grade != "unreachable" || len(r.Errors) == 0 {
		t.Fatalf("report %+v", r)
	}
}

func TestSiteBase(t *testing.T) {
	cases := map[string]string{
		"https://a.example":                 "/",
		"https://a.example/":                "/",
		"https://a.example/shop":            "/shop/",
		"https://a.example/shop/":           "/shop/",
		"https://a.example/shop/index.html": "/shop/",
		"https://a.example/a/../b/":         "/b/",
	}
	for in, want := range cases {
		if got := SiteBase(in); got != want {
			t.Errorf("SiteBase(%q) = %q want %q", in, got, want)
		}
	}
}

func TestClassifyCard(t *testing.T) {
	cases := []struct {
		card map[string]any
		want string
	}{
		{map[string]any{"name": "a"}, CardUnsigned},
		{map[string]any{"proof": map[string]any{"alg": "ed25519", "sigEd25519": "x"}}, CardClassicalOnly},
		{map[string]any{"proof": map[string]any{"alg": "hybrid-ed25519-mldsa65", "sigEd25519": "x"}}, CardInvalid},
		{map[string]any{"proof": map[string]any{"alg": "hybrid-ed25519-mldsa65", "sigEd25519": "x", "sigMlDsa65": "y"}}, CardPQHybridClaimed},
		{map[string]any{"signatures": []any{map[string]any{"protected": "x"}}}, CardClassicalOnly},
		{map[string]any{"signatures": []any{map[string]any{"protected": "eyJhbGciOiJFZERTQSIsInR5cCI6IkpPU0UiLCJraWQiOiJrIn0"}}}, CardClassicalOnly},
		{map[string]any{"signatures": []any{map[string]any{"protected": "eyJhbGciOiJFZERTQSIsInR5cCI6IkpPU0UiLCJraWQiOiJrIn0"}, map[string]any{"protected": "eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJKT1NFIiwia2lkIjoiayJ9"}}}, CardPQHybridClaimed},
		{map[string]any{"proof": "nope"}, CardUnsigned},
	}
	for i, c := range cases {
		if got, _ := ClassifyCard(c.card); got != c.want {
			t.Errorf("case %d: %s want %s", i, got, c.want)
		}
	}
}

func TestParseHSTS(t *testing.T) {
	if n, ok := parseHSTS(`max-age="63072000"; includeSubDomains`); !ok || n != 63072000 {
		t.Fatal(n, ok)
	}
	if _, ok := parseHSTS("max-age=0"); ok {
		t.Fatal("max-age=0 must not count")
	}
}

// IsPQGroupName is a test helper.
func IsPQGroupName(n string) bool {
	for _, g := range append(otherPQGroups, PQGroup, mlkem1024) {
		if GroupName(g) == n {
			return true
		}
	}
	return false
}
