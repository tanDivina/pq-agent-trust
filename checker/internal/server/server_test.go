package server

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tanDivina/pq-agent-trust/checker/internal/check"
)

func do(t *testing.T, h http.Handler, method, path, origin, body string) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func errCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var m map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	s, _ := m["error"].(string)
	return s
}

// tlsTarget is a local HTTPS server plus a Checker allowed to reach it.
func tlsTarget(t *testing.T) (*httptest.Server, *check.Checker) {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.NotFoundHandler())
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	return ts, &check.Checker{Guard: &check.Guard{AllowPrivate: true}, RootCAs: pool}
}

func TestGuardErrors(t *testing.T) {
	s := New(Config{Checker: &check.Checker{Guard: &check.Guard{}}})
	cases := map[string]struct {
		code int
		err  string
	}{
		"":                         {400, "invalid_url"},
		"http://example.com":       {400, "invalid_url"},
		"https://u:p@example.com":  {400, "invalid_url"},
		"https://127.0.0.1":        {403, "blocked_target"},
		"https://169.254.169.254":  {403, "blocked_target"},
		"https://[::1]":            {403, "blocked_target"},
		"https://localhost":        {403, "blocked_target"},
		"https://example.com:6379": {403, "blocked_target"},
	}
	for u, want := range cases {
		w := do(t, s, "GET", "/check?url="+url.QueryEscape(u), "", "")
		if w.Code != want.code || errCode(t, w) != want.err {
			t.Errorf("%q: %d %s, want %d %s", u, w.Code, w.Body, want.code, want.err)
		}
	}
}

func TestCORS(t *testing.T) {
	s := New(Config{Checker: &check.Checker{Guard: &check.Guard{}}, AllowedOrigins: []string{"https://demo.example"}})
	if w := do(t, s, "GET", "/healthz", "https://demo.example", ""); w.Header().Get("Access-Control-Allow-Origin") != "https://demo.example" || w.Body.String() != "ok" {
		t.Fatalf("allowed origin not echoed: %v %q", w.Header(), w.Body)
	}
	if w := do(t, s, "GET", "/healthz", "https://evil.example", ""); w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("unexpected CORS for other origin")
	}
	if w := do(t, s, "OPTIONS", "/mcp", "https://demo.example", ""); w.Code != http.StatusNoContent || !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "Mcp-Protocol-Version") {
		t.Fatalf("preflight %d %v", w.Code, w.Header())
	}
	if w := do(t, s, "POST", "/check", "", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /check code %d", w.Code)
	}
	def := New(Config{Checker: &check.Checker{Guard: &check.Guard{}}})
	if w := do(t, def, "GET", "/healthz", "https://any.example", ""); w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal("default CORS should be *")
	}
}

func TestCheckRateLimitAndCache(t *testing.T) {
	ts, c := tlsTarget(t)
	s := New(Config{Checker: c, Burst: 2, RatePerMinute: 1, CacheTTL: -1})
	path := "/check?url=" + url.QueryEscape(ts.URL)
	for i := 0; i < 2; i++ {
		w := do(t, s, "GET", path, "", "")
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "public, max-age=600" {
			t.Fatalf("request %d: %d %s", i, w.Code, w.Body)
		}
		var rep check.Report
		if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Schema != check.Schema || !rep.PQKeyExchange.Supported || rep.Grade != "pq-ready" {
			t.Fatalf("report %+v", rep)
		}
	}
	w := do(t, s, "GET", path, "", "")
	if w.Code != http.StatusTooManyRequests || errCode(t, w) != "rate_limited" || w.Header().Get("Retry-After") == "" {
		t.Fatalf("third request: %d %s", w.Code, w.Body)
	}

	cached := New(Config{Checker: c, Burst: 1, RatePerMinute: 1})
	if w := do(t, cached, "GET", path, "", ""); w.Header().Get("X-Cache") != "miss" {
		t.Fatalf("first %d", w.Code)
	}
	if w := do(t, cached, "GET", path, "", ""); w.Code != http.StatusOK || w.Header().Get("X-Cache") != "hit" {
		t.Fatalf("cache hit should bypass the rate limit: %d %s", w.Code, w.Header().Get("X-Cache"))
	}
}

func TestUnreachable502(t *testing.T) {
	ts, c := tlsTarget(t)
	u := ts.URL
	ts.Close()
	s := New(Config{Checker: c})
	w := do(t, s, "GET", "/check?url="+url.QueryEscape(u), "", "")
	if w.Code != http.StatusBadGateway || errCode(t, w) != "handshake_failed" || !strings.Contains(w.Body.String(), `"report"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func rpc(t *testing.T, s http.Handler, body string) (int, map[string]any) {
	t.Helper()
	w := do(t, s, "POST", "/mcp", "", body)
	var m map[string]any
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
			t.Fatalf("bad json %q", w.Body)
		}
	}
	return w.Code, m
}

func TestMCPLegacyFlow(t *testing.T) {
	ts, c := tlsTarget(t)
	s := New(Config{Checker: c})
	_, m := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	res := m["result"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" || res["serverInfo"] == nil {
		t.Fatalf("initialize %v", m)
	}
	if code, _ := rpc(t, s, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != http.StatusAccepted {
		t.Fatalf("notification code %d", code)
	}
	_, m = rpc(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	tools := m["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["name"] != "check_pq_readiness" {
		t.Fatalf("tools %v", m)
	}
	_, m = rpc(t, s, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"check_pq_readiness","arguments":{"url":"`+ts.URL+`"}}}`)
	res = m["result"].(map[string]any)
	if res["isError"] != false {
		t.Fatalf("call %v", m)
	}
	txt := res["content"].([]any)[0].(map[string]any)["text"].(string)
	var rep check.Report
	if err := json.Unmarshal([]byte(txt), &rep); err != nil || rep.Schema != check.Schema {
		t.Fatalf("text content %q", txt)
	}
	strict := New(Config{Checker: &check.Checker{Guard: &check.Guard{}}})
	_, m = rpc(t, strict, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"check_pq_readiness","arguments":{"url":"https://169.254.169.254"}}}`)
	res = m["result"].(map[string]any)
	if res["isError"] != true || !strings.Contains(res["content"].([]any)[0].(map[string]any)["text"].(string), "blocked_target") {
		t.Fatalf("blocked call %v", m)
	}
	_, m = rpc(t, s, `{"jsonrpc":"2.0","id":5,"method":"nope"}`)
	if m["error"].(map[string]any)["code"].(float64) != -32601 {
		t.Fatalf("unknown method %v", m)
	}
}

func TestMCPStateless(t *testing.T) {
	_, c := tlsTarget(t)
	s := New(Config{Checker: c})
	_, m := rpc(t, s, `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`)
	res := m["result"].(map[string]any)
	if res["resultType"] != "complete" || res["supportedVersions"] == nil || res["cacheScope"] != "public" {
		t.Fatalf("discover %v", m)
	}
	_, m = rpc(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`)
	if m["result"].(map[string]any)["resultType"] != "complete" {
		t.Fatalf("list %v", m)
	}
	code, m := rpc(t, s, `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1999-01-01"}}}`)
	if code != http.StatusBadRequest || m["error"].(map[string]any)["code"].(float64) != -32022 {
		t.Fatalf("bad version %d %v", code, m)
	}
}
