// Package check probes a host for post-quantum TLS readiness and agent artifacts.
package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Version of the checker, reported in every result.
const Version = "0.1.0"

// Schema identifies the report format (docs/ARCHITECTURE.md 5.1).
const Schema = "pq-agent-trust/readiness/v1"

// UserAgent is sent on artifact fetches.
const UserAgent = "pq-agent-trust-checker/" + Version + " (+https://github.com/tanDivina/pq-agent-trust)"

// Checker runs readiness checks. Guard must be set.
type Checker struct {
	Guard            *Guard
	HandshakeTimeout time.Duration // per handshake, default 5s
	DialTimeout      time.Duration // per TCP connect, default 4s
	CardTimeout      time.Duration // per artifact GET, default 6s
	TotalTimeout     time.Duration // whole check, default 25s
	MaxCardBytes     int64         // per artifact body, default 64 KiB
	Parallel         int           // concurrent handshakes per check, default 4
	RootCAs          *x509.CertPool
	Now              func() time.Time
}

func (c *Checker) handshakeTimeout() time.Duration { return dflt(c.HandshakeTimeout, 5*time.Second) }
func (c *Checker) dialTimeout() time.Duration      { return dflt(c.DialTimeout, 4*time.Second) }
func (c *Checker) cardTimeout() time.Duration      { return dflt(c.CardTimeout, 6*time.Second) }
func (c *Checker) totalTimeout() time.Duration     { return dflt(c.TotalTimeout, 25*time.Second) }
func (c *Checker) maxCardBytes() int64 {
	if c.MaxCardBytes > 0 {
		return c.MaxCardBytes
	}
	return 64 << 10
}
func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func dflt(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// TargetInfo is the target block.
type TargetInfo struct {
	Input string `json:"input"`
	Host  string `json:"host"`
	Port  int    `json:"port"`
	IP    string `json:"ip,omitempty"`
}

// CheckerInfo is the checker block.
type CheckerInfo struct {
	Version string `json:"version"`
	Go      string `json:"go"`
}

// TLSInfo describes the handshake a modern client (Go defaults, which offer
// X25519MLKEM768 first) gets.
type TLSInfo struct {
	Version           string `json:"version"`
	NegotiatedGroup   string `json:"negotiatedGroup"`
	GroupID           uint16 `json:"groupId"`
	PQKeyExchange     bool   `json:"pqKeyExchange"`
	HelloRetryRequest bool   `json:"helloRetryRequest"`
	CipherSuite       string `json:"cipherSuite"`
	ALPN              string `json:"alpn"`
}

// Probe is one single-group handshake.
type Probe struct {
	Group     string `json:"group"`
	ID        uint16 `json:"id"`
	Supported bool   `json:"supported"`
	Ms        int64  `json:"ms"`
	Error     string `json:"error,omitempty"`
}

// Legacy reports which older versions the server still accepts.
type Legacy struct {
	TLS12 bool `json:"tls12"`
	TLS11 bool `json:"tls11"`
	TLS10 bool `json:"tls10"`
}

// PQResult is the pqKeyExchange summary block (task contract).
type PQResult struct {
	Supported bool   `json:"supported"`
	Group     string `json:"group"`
	// X25519MLKEM768 is the result of the probe that offered only that group.
	X25519MLKEM768 bool `json:"x25519mlkem768"`
}

// Report is the JSON returned by GET /check and the MCP tool. It carries the
// docs/ARCHITECTURE.md 5.1 fields plus the summary fields of the original
// task contract (host, tlsVersion, pqKeyExchange, classicalFallbackGroup,
// agentCard, recommendations).
type Report struct {
	Schema         string         `json:"schema"`
	Target         TargetInfo     `json:"target"`
	Host           string         `json:"host"`
	CheckedAt      time.Time      `json:"checkedAt"`
	DurationMs     int64          `json:"durationMs"`
	Checker        CheckerInfo    `json:"checker"`
	Reachable      bool           `json:"reachable"`
	TLS            TLSInfo        `json:"tls"`
	Probes         []Probe        `json:"probes"`
	Legacy         Legacy         `json:"legacy"`
	Certificate    CertInfo       `json:"certificate"`
	HTTP           HTTPInfo       `json:"http"`
	AgentArtifacts AgentArtifacts `json:"agentArtifacts"`
	Score          int            `json:"score"`
	ScoreBreakdown []ScoreItem    `json:"scoreBreakdown"`
	Grade          string         `json:"grade"`
	Findings       []Finding      `json:"findings"`

	TLSVersion             string          `json:"tlsVersion"`
	PQKeyExchange          PQResult        `json:"pqKeyExchange"`
	ClassicalFallbackGroup string          `json:"classicalFallbackGroup"`
	AgentCard              AgentCardResult `json:"agentCard"`
	Recommendations        []string        `json:"recommendations"`
	Errors                 []string        `json:"errors,omitempty"`

	// TimedOut is set when nothing completed and at least one step timed out.
	TimedOut bool `json:"-"`
}

type hsResult struct {
	st  tls.ConnectionState
	err error
	ms  int64
}

// Check validates raw with the SSRF guard, then (all to one pinned IP):
//
//  1. single-group TLS 1.3 handshakes: X25519MLKEM768 alone (supported_groups
//     and key_share carry nothing else), SecP256r1MLKEM768 alone,
//     SecP384r1MLKEM1024 alone, and classical X25519 alone;
//  2. a classical handshake offering X25519, P-256, P-384, P-521, giving the
//     group a pre-2024 client falls back to;
//  3. a modern-client handshake with Go defaults (tls block, certificate);
//  4. TLS 1.2, 1.1 and 1.0 only handshakes (legacy block);
//  5. HTTP GETs for HSTS, agent-manifest.json, the PQ card and the A2A card.
//
// Guard failures return ErrInvalidURL, ErrBlocked or ErrDNS. A host that
// completes no handshake yields a Report with Reachable=false, not an error.
func (c *Checker) Check(ctx context.Context, raw string) (*Report, error) {
	ctx, cancel := context.WithTimeout(ctx, c.totalTimeout())
	defer cancel()
	start := c.now()

	t, err := c.Guard.Resolve(ctx, raw)
	if err != nil {
		return nil, err
	}
	r := &Report{
		Schema:    Schema,
		Target:    TargetInfo{Input: strings.TrimSpace(raw), Host: t.Host, Port: t.Port},
		Host:      t.Host,
		CheckedAt: start.UTC().Truncate(time.Second),
		Checker:   CheckerInfo{Version: Version, Go: runtime.Version()},
		Probes:    []Probe{},
	}
	defer func() { r.DurationMs = c.now().Sub(start).Milliseconds() }()

	// Pin one reachable IP so every probe talks to the same server.
	conn, ip, err := c.dialPinned(ctx, t, netip.Addr{})
	if err != nil {
		r.Errors = append(r.Errors, "connect: "+shortErr(err))
		r.TimedOut = isTimeout(err)
		c.finish(r)
		return r, nil
	}
	conn.Close()
	r.Target.IP = ip.String()

	specs := map[string]hsSpec{
		"X25519MLKEM768":     {groups: []tls.CurveID{tls.X25519MLKEM768}, minVer: tls.VersionTLS13, maxVer: tls.VersionTLS13},
		"SecP256r1MLKEM768":  {groups: []tls.CurveID{tls.SecP256r1MLKEM768}, minVer: tls.VersionTLS13, maxVer: tls.VersionTLS13},
		"SecP384r1MLKEM1024": {groups: []tls.CurveID{tls.SecP384r1MLKEM1024}, minVer: tls.VersionTLS13, maxVer: tls.VersionTLS13},
		"X25519":             {groups: []tls.CurveID{tls.X25519}, minVer: tls.VersionTLS12, maxVer: tls.VersionTLS13},
		"classical":          {groups: classicalGroups, minVer: tls.VersionTLS12, maxVer: tls.VersionTLS13},
		"default":            {minVer: tls.VersionTLS12, maxVer: tls.VersionTLS13},
		"tls12":              {minVer: tls.VersionTLS12, maxVer: tls.VersionTLS12},
		"tls11":              {minVer: tls.VersionTLS11, maxVer: tls.VersionTLS11},
		"tls10":              {minVer: tls.VersionTLS10, maxVer: tls.VersionTLS10},
	}
	res := map[string]hsResult{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	par := c.Parallel
	if par <= 0 {
		par = 4
	}
	sem := make(chan struct{}, par)
	for name, spec := range specs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			t0 := time.Now()
			st, err := c.handshake(ctx, t, ip, spec)
			mu.Lock()
			res[name] = hsResult{st: st, err: err, ms: time.Since(t0).Milliseconds()}
			mu.Unlock()
		}()
	}
	wg.Wait()

	ok := func(name string) bool { return res[name].err == nil }
	anyTimeout := false
	for _, v := range res {
		if v.err == nil {
			r.Reachable = true
		} else if isTimeout(v.err) {
			anyTimeout = true
		}
	}

	// Single-group probes.
	for _, g := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519} {
		name := GroupName(g)
		h := res[name]
		p := Probe{Group: name, ID: uint16(g), Ms: h.ms, Supported: h.err == nil && h.st.CurveID == g}
		if h.err != nil {
			p.Error = shortErr(h.err)
		}
		r.Probes = append(r.Probes, p)
		if p.Supported && IsPQGroup(g) {
			if !r.PQKeyExchange.Supported {
				r.PQKeyExchange.Group = name
			}
			r.PQKeyExchange.Supported = true
			if g == tls.X25519MLKEM768 {
				r.PQKeyExchange.X25519MLKEM768 = true
				r.PQKeyExchange.Group = name
			}
		}
	}

	if ok("classical") {
		r.ClassicalFallbackGroup = GroupName(res["classical"].st.CurveID)
	}

	// Modern client view.
	if d := res["default"]; d.err == nil {
		st := d.st
		r.TLS = TLSInfo{
			Version:           VersionName(st.Version),
			NegotiatedGroup:   GroupName(st.CurveID),
			GroupID:           uint16(st.CurveID),
			PQKeyExchange:     IsPQGroup(st.CurveID),
			HelloRetryRequest: st.HelloRetryRequest,
			CipherSuite:       tls.CipherSuiteName(st.CipherSuite),
			ALPN:              st.NegotiatedProtocol,
		}
		if r.TLS.PQKeyExchange && !r.PQKeyExchange.Supported {
			r.PQKeyExchange.Supported, r.PQKeyExchange.Group = true, r.TLS.NegotiatedGroup
		}
	}
	r.Legacy = Legacy{TLS12: ok("tls12"), TLS11: ok("tls11"), TLS10: ok("tls10")}

	// Best version: the modern handshake, else the newest legacy one that worked.
	r.TLSVersion = r.TLS.Version
	if r.TLSVersion == "" {
		for _, n := range []string{"classical", "tls12", "tls11", "tls10"} {
			if ok(n) {
				r.TLSVersion = VersionName(res[n].st.Version)
				break
			}
		}
	}
	for _, n := range []string{"default", "classical", "X25519MLKEM768", "tls12", "tls11", "tls10"} {
		if ok(n) {
			r.Certificate = c.certInfo(res[n].st.PeerCertificates, t.Host, c.now())
			break
		}
	}

	if !r.Reachable {
		for _, n := range []string{"default", "classical"} {
			r.Errors = append(r.Errors, n+" handshake: "+shortErr(res[n].err))
		}
		r.TimedOut = anyTimeout
		c.finish(r)
		return r, nil
	}

	r.HTTP, r.AgentArtifacts, r.AgentCard = c.fetchArtifacts(ctx, t, ip, raw)
	c.finish(r)
	return r, nil
}

func (c *Checker) finish(r *Report) {
	if r.AgentCard.Level == "" {
		r.AgentCard.Level = CardNone
	}
	r.Score, r.ScoreBreakdown = Score(r)
	r.Grade = Grade(r)
	r.Findings = Findings(r)
	r.Recommendations = Recommendations(r.Findings)
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// shortErr strips addresses and wrapping from network errors for the report.
func shortErr(err error) string {
	if err == nil {
		return ""
	}
	if isTimeout(err) {
		return "timeout"
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && strings.HasPrefix(s, "dial tcp") {
		s = "connect failed: " + s[i+2:]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
