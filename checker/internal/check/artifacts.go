package check

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// Well-known locations (docs/ARCHITECTURE.md 2.1 to 2.3). Change here if the
// layout changes.
const (
	// PQCardPath is where a PQ Agent Card v1 lives by default.
	PQCardPath = "/.well-known/pq-agent-card.json"
	// ManifestFile is the challenge's agent manifest, in the site base folder.
	ManifestFile = "agent-manifest.json"
)

// A2ACardPaths: A2A v1.0 registers /.well-known/agent-card.json; older A2A
// drafts (0.2.x) used /.well-known/agent.json, which deployed agents still serve.
var A2ACardPaths = []string{"/.well-known/agent-card.json", "/.well-known/agent.json"}

// HybridProofAlg must match packages/core ALG_HYBRID.
const HybridProofAlg = "hybrid-ed25519-mldsa65"

// ClassicalProofAlg must match packages/core ALG_CLASSICAL.
const ClassicalProofAlg = "ed25519"

// Agent card levels. The checker reads structure only and never verifies
// signatures (packages/core verifyCard and <pq-agent-badge> do that in the
// browser), hence "claimed".
const (
	CardPQHybridClaimed = "pq-hybrid-claimed"
	CardClassicalOnly   = "classical-only"
	CardUnsigned        = "unsigned"
	CardInvalid         = "invalid"
	CardNone            = "none"
)

// ArtifactStatus is one fetched agent artifact.
type ArtifactStatus struct {
	URL    string `json:"url"`
	Status int    `json:"status"` // HTTP status, 0 if the request failed
	CORS   string `json:"cors,omitempty"`
	Error  string `json:"error,omitempty"`
}

// AgentArtifacts is the agentArtifacts block (docs/ARCHITECTURE.md 5.1).
type AgentArtifacts struct {
	AgentManifest ArtifactStatus `json:"agentManifest"`
	PQCard        ArtifactStatus `json:"pqCard"`
	A2ACard       ArtifactStatus `json:"a2aCard"`
}

// HTTPInfo is the http block.
type HTTPInfo struct {
	Status     int   `json:"status"`
	HSTS       bool  `json:"hsts"`
	HSTSMaxAge int64 `json:"hstsMaxAge"`
}

// AgentCardResult is the agentCard summary block (task contract).
type AgentCardResult struct {
	Found bool   `json:"found"`
	URL   string `json:"url,omitempty"`
	Kind  string `json:"kind,omitempty"` // "pq-agent-card" or "a2a-agent-card"
	Level string `json:"level"`
	// Verified is always false: signatures are not checked server-side.
	Verified bool   `json:"verified"`
	Name     string `json:"name,omitempty"`
	ProofAlg string `json:"proofAlg,omitempty"`
}

// ClassifyCard inspects a parsed card and returns its level. Recognised
// signatures: the PQ Agent Trust "proof" object and A2A's "signatures" array.
func ClassifyCard(card map[string]any) (level, proofAlg string) {
	if p, ok := card["proof"].(map[string]any); ok {
		alg, _ := p["alg"].(string)
		switch {
		case alg == HybridProofAlg && nonEmptyString(p["sigEd25519"]) && nonEmptyString(p["sigMlDsa65"]):
			return CardPQHybridClaimed, alg
		case alg == ClassicalProofAlg && nonEmptyString(p["sigEd25519"]):
			return CardClassicalOnly, alg
		default:
			return CardInvalid, alg
		}
	}
	if sigs, ok := card["signatures"].([]any); ok && len(sigs) > 0 {
		// A2A JWS signatures. Decode the protected headers (structure only, no
		// verification): an EdDSA plus an ML-DSA-65 entry is the hybrid export that
		// packages/core signA2ACard writes.
		algs := map[string]bool{}
		for _, s := range sigs {
			m, _ := s.(map[string]any)
			prot, _ := m["protected"].(string)
			raw, err := base64.RawURLEncoding.DecodeString(prot)
			if err != nil {
				continue
			}
			var h struct {
				Alg string `json:"alg"`
			}
			if json.Unmarshal(raw, &h) == nil && h.Alg != "" {
				algs[h.Alg] = true
			}
		}
		if algs["ML-DSA-65"] && algs["EdDSA"] {
			return CardPQHybridClaimed, "jws:EdDSA+ML-DSA-65"
		}
		return CardClassicalOnly, "jws"
	}
	return CardUnsigned, ""
}

func nonEmptyString(v any) bool {
	s, ok := v.(string)
	return ok && s != ""
}

type fetched struct {
	ArtifactStatus
	header http.Header
	body   []byte
}

// httpClient returns a client that only ever dials the pinned IP, follows at
// most 3 redirects within the same https origin, ignores proxies and caps
// header size. Bodies are capped by get.
func (c *Checker) httpClient(t Target, ip netip.Addr, origin string) *http.Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, _, err := c.dialPinned(ctx, t, ip)
			return conn, err
		},
		TLSClientConfig:        &tls.Config{ServerName: t.Host, RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    c.handshakeTimeout(),
		ResponseHeaderTimeout:  c.handshakeTimeout(),
		MaxResponseHeaderBytes: 32 << 10,
		DisableKeepAlives:      true,
		Proxy:                  nil,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   c.cardTimeout(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, strings.TrimPrefix(origin, "https://")) {
				return fmt.Errorf("redirect to another origin (%s) not followed", req.URL.Redacted())
			}
			return nil
		},
	}
}

func (c *Checker) get(ctx context.Context, client *http.Client, u string, follow bool) fetched {
	f := fetched{ArtifactStatus: ArtifactStatus{URL: u}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		f.Error = err.Error()
		return f
	}
	req.Header.Set("Accept", "application/json, */*;q=0.5")
	req.Header.Set("User-Agent", UserAgent)
	cl := client
	if !follow {
		cp := *client
		cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		cl = &cp
	}
	resp, err := cl.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		f.Error = shortErr(err)
		return f
	}
	defer resp.Body.Close()
	f.Status, f.header = resp.StatusCode, resp.Header
	f.URL = resp.Request.URL.String()
	f.CORS = resp.Header.Get("Access-Control-Allow-Origin")
	if resp.StatusCode == http.StatusOK {
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, c.maxCardBytes()+1))
		switch {
		case rerr != nil:
			f.Error = shortErr(rerr)
		case int64(len(body)) > c.maxCardBytes():
			f.Error = fmt.Sprintf("body larger than %d bytes", c.maxCardBytes())
		default:
			f.body = body
		}
	}
	return f
}

// firstOK tries urls in order and returns the first 200 (or the last attempt).
func (c *Checker) firstOK(ctx context.Context, client *http.Client, urls []string) fetched {
	var last fetched
	for _, u := range urls {
		last = c.get(ctx, client, u, true)
		if last.Status == http.StatusOK {
			return last
		}
	}
	return last
}

// fetchArtifacts collects HSTS, the agent manifest, the PQ card and the A2A
// card. Three independent chains run in parallel.
func (c *Checker) fetchArtifacts(ctx context.Context, t Target, ip netip.Addr, raw string) (HTTPInfo, AgentArtifacts, AgentCardResult) {
	origin := "https://" + t.Host
	if t.Port != 443 {
		origin += ":" + strconv.Itoa(t.Port)
	}
	client := c.httpClient(t, ip, origin)
	defer client.Transport.(*http.Transport).CloseIdleConnections()
	base := SiteBase(raw)

	var (
		wg              sync.WaitGroup
		hinfo           HTTPInfo
		manifest, pq, a fetched
	)
	wg.Add(3)
	go func() { // HSTS from the first response for the page the user gave
		defer wg.Done()
		f := c.get(ctx, client, origin+inputPath(raw), false)
		hinfo.Status = f.Status
		if f.header != nil {
			hinfo.HSTSMaxAge, hinfo.HSTS = parseHSTS(f.header.Get("Strict-Transport-Security"))
		}
	}()
	go func() { // manifest, then PQ card (manifest pointer first)
		defer wg.Done()
		mURLs := []string{origin + base + ManifestFile}
		if base != "/" {
			mURLs = append(mURLs, origin+"/"+ManifestFile)
		}
		manifest = c.firstOK(ctx, client, mURLs)
		var cardURLs []string
		if manifest.Status == http.StatusOK {
			if p := manifestCardPointer(manifest.body, manifest.URL, origin); p != "" {
				cardURLs = append(cardURLs, p)
			}
		}
		if base != "/" {
			cardURLs = append(cardURLs, origin+base+strings.TrimPrefix(PQCardPath, "/"))
		}
		cardURLs = append(cardURLs, origin+PQCardPath)
		pq = c.firstOK(ctx, client, dedupe(cardURLs))
	}()
	go func() {
		defer wg.Done()
		var urls []string
		for _, p := range A2ACardPaths {
			urls = append(urls, origin+p)
		}
		a = c.firstOK(ctx, client, urls)
	}()
	wg.Wait()

	arts := AgentArtifacts{AgentManifest: manifest.ArtifactStatus, PQCard: pq.ArtifactStatus, A2ACard: a.ArtifactStatus}
	card := AgentCardResult{Level: CardNone}
	switch {
	case pq.Status == http.StatusOK:
		card = summarise(pq, "pq-agent-card")
	case a.Status == http.StatusOK:
		card = summarise(a, "a2a-agent-card")
	}
	return hinfo, arts, card
}

func summarise(f fetched, kind string) AgentCardResult {
	r := AgentCardResult{Found: true, URL: f.URL, Kind: kind, Level: CardInvalid}
	var card map[string]any
	if f.body == nil || json.Unmarshal(f.body, &card) != nil {
		return r
	}
	if n, ok := card["name"].(string); ok && len(n) <= 200 {
		r.Name = n
	}
	r.Level, r.ProofAlg = ClassifyCard(card)
	return r
}

// manifestCardPointer reads pq_trust.card from a manifest and resolves it
// against the manifest URL. Only same-origin https pointers are followed.
func manifestCardPointer(body []byte, manifestURL, origin string) string {
	var m struct {
		PQTrust struct {
			Card string `json:"card"`
		} `json:"pq_trust"`
	}
	if json.Unmarshal(body, &m) != nil || m.PQTrust.Card == "" {
		return ""
	}
	b, err := url.Parse(manifestURL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(m.PQTrust.Card)
	if err != nil {
		return ""
	}
	u := b.ResolveReference(ref)
	if u.Scheme != "https" || !strings.EqualFold("https://"+u.Host, origin) {
		return ""
	}
	return u.String()
}

func inputPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.EscapedPath() == "" {
		return "/"
	}
	return u.EscapedPath()
}

func parseHSTS(v string) (int64, bool) {
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		if len(part) > 8 && strings.EqualFold(part[:8], "max-age=") {
			n, err := strconv.ParseInt(strings.Trim(part[8:], `"`), 10, 64)
			if err == nil && n > 0 {
				return n, true
			}
		}
	}
	return 0, false
}

func dedupe(ss []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
