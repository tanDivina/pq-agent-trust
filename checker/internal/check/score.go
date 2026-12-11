package check

import (
	"fmt"
	"sort"
	"strings"
)

// ScoreItem is one line of the score breakdown.
type ScoreItem struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
	Max    int    `json:"max"`
	Detail string `json:"detail"`
}

// Finding is one result line (docs/ARCHITECTURE.md 5.1).
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // fail, warn, info, pass
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
}

// Score is transport-only, 0 to 100 (docs/ARCHITECTURE.md 5.1; keep README in sync):
//
//	pq-key-exchange  60  X25519MLKEM768 negotiated when offered alone (60);
//	                     only another ML-KEM group (45); none (0)
//	tls13            20  TLS 1.3 negotiated by a modern client
//	no-legacy-tls    10  TLS 1.0 and 1.1 both refused
//	hsts             10  Strict-Transport-Security with max-age > 0
//
// The certificate is reported but not scored: the CA/Browser Forum has not yet
// allowed ML-DSA in publicly trusted TLS certificates, so every public site
// would lose the same points. The agent card is reported, not scored: it is
// verified in the browser by packages/web.
func Score(r *Report) (int, []ScoreItem) {
	if !r.Reachable {
		return 0, []ScoreItem{
			{Name: "pq-key-exchange", Max: 60, Detail: "unreachable"},
			{Name: "tls13", Max: 20, Detail: "unreachable"},
			{Name: "no-legacy-tls", Max: 10, Detail: "unreachable"},
			{Name: "hsts", Max: 10, Detail: "unreachable"},
		}
	}
	kx := ScoreItem{Name: "pq-key-exchange", Max: 60, Detail: "no post-quantum key exchange"}
	switch {
	case r.PQKeyExchange.X25519MLKEM768:
		kx.Points, kx.Detail = 60, "X25519MLKEM768 negotiated"
	case r.PQKeyExchange.Supported:
		kx.Points, kx.Detail = 45, r.PQKeyExchange.Group+" only (X25519MLKEM768 refused)"
	}
	t13 := ScoreItem{Name: "tls13", Max: 20, Detail: firstNonEmpty(r.TLSVersion, "no handshake")}
	if r.TLSVersion == "TLS 1.3" {
		t13.Points = 20
	}
	leg := ScoreItem{Name: "no-legacy-tls", Max: 10, Detail: "TLS 1.0 and 1.1 refused"}
	if r.Legacy.TLS10 || r.Legacy.TLS11 {
		leg.Detail = legacyDetail(r.Legacy)
	} else {
		leg.Points = 10
	}
	hs := ScoreItem{Name: "hsts", Max: 10, Detail: "no Strict-Transport-Security header"}
	if r.HTTP.HSTS {
		hs.Points, hs.Detail = 10, fmt.Sprintf("max-age=%d", r.HTTP.HSTSMaxAge)
	}
	items := []ScoreItem{kx, t13, leg, hs}
	total := 0
	for _, it := range items {
		total += it.Points
	}
	return total, items
}

func legacyDetail(l Legacy) string {
	var on []string
	if l.TLS10 {
		on = append(on, "TLS 1.0")
	}
	if l.TLS11 {
		on = append(on, "TLS 1.1")
	}
	return strings.Join(on, " and ") + " still accepted"
}

// Grade per docs/ARCHITECTURE.md 5.1.
func Grade(r *Report) string {
	switch {
	case !r.Reachable:
		return "unreachable"
	case !r.PQKeyExchange.Supported:
		return "classical"
	case r.TLSVersion == "TLS 1.3" && !r.Legacy.TLS10 && !r.Legacy.TLS11 && !r.TLS.HelloRetryRequest:
		return "pq-ready"
	default:
		return "pq-partial"
	}
}

const enablePQ = "Enable X25519MLKEM768. It is on by default in OpenSSL 3.5+, Go 1.24+ and BoringSSL; on nginx built against OpenSSL 3.5+ set ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1."

// Findings lists results, failures first.
func Findings(r *Report) []Finding {
	if !r.Reachable {
		return []Finding{{ID: "unreachable", Severity: "fail", Title: "No TLS handshake",
			Detail: strings.Join(r.Errors, "; "), Fix: "Check that the host serves HTTPS on this port."}}
	}
	var f []Finding
	add := func(id, sev, title, detail, fix string) {
		f = append(f, Finding{ID: id, Severity: sev, Title: title, Detail: detail, Fix: fix})
	}
	switch {
	case r.PQKeyExchange.X25519MLKEM768:
		add("kex-pq", "pass", "Post-quantum key exchange", "X25519MLKEM768 negotiated when offered alone", "")
	case r.PQKeyExchange.Supported:
		add("kex-pq", "warn", "Post-quantum key exchange, uncommon group",
			r.PQKeyExchange.Group+" negotiated, X25519MLKEM768 refused. Browsers and most agent runtimes offer X25519MLKEM768 first.", enablePQ)
	default:
		add("kex-pq", "fail", "No post-quantum key exchange",
			"Agent traffic to this host can be recorded now and decrypted later by a quantum computer (harvest now, decrypt later).", enablePQ)
	}
	if r.TLS.HelloRetryRequest {
		add("kex-hrr", "warn", "HelloRetryRequest needed",
			"The server did not accept a modern client's first key share and asked for "+r.TLS.NegotiatedGroup+", costing a round trip.",
			"Prefer X25519MLKEM768 in the server's group list.")
	}
	if r.TLSVersion == "TLS 1.3" {
		add("tls13", "pass", "TLS 1.3", "Negotiated by a modern client", "")
	} else {
		add("tls13", "fail", "No TLS 1.3", "Best version: "+firstNonEmpty(r.TLSVersion, "none"),
			"Enable TLS 1.3. Post-quantum key exchange groups exist only for TLS 1.3.")
	}
	if r.Legacy.TLS10 || r.Legacy.TLS11 {
		add("legacy-tls", "warn", "Legacy TLS enabled", legacyDetail(r.Legacy), "Disable TLS 1.0 and 1.1.")
	} else {
		add("legacy-tls", "pass", "No legacy TLS", "TLS 1.0 and 1.1 refused", "")
	}
	if r.HTTP.HSTS {
		add("hsts", "pass", "HSTS", fmt.Sprintf("max-age=%d", r.HTTP.HSTSMaxAge), "")
	} else {
		add("hsts", "warn", "No HSTS", "No Strict-Transport-Security header on "+inputPath(r.Target.Input),
			"Send Strict-Transport-Security: max-age=63072000; includeSubDomains.")
	}
	cert := r.Certificate
	if cert.Valid {
		add("cert-valid", "pass", "Certificate valid", cert.Subject+", issued by "+cert.Issuer, "")
		if cert.DaysLeft <= 30 {
			add("cert-expiry", "warn", "Certificate expires soon", fmt.Sprintf("%d days left", cert.DaysLeft), "Renew the certificate.")
		}
	} else {
		add("cert-valid", "fail", "Certificate does not verify", firstNonEmpty(cert.VerifyError, "unknown error"),
			"Serve a publicly trusted certificate for this host name with its full chain.")
	}
	if cert.PQSignature {
		add("cert-pq", "pass", "Post-quantum certificate", cert.SignatureAlgorithm, "")
	} else {
		add("cert-classical", "info", "Certificate is classical",
			fmt.Sprintf("%s key, %s signature. Publicly trusted ML-DSA TLS certificates are not allowed yet (CA/Browser Forum ballot still pending in 2026).", cert.KeyAlg, cert.SignatureAlgorithm),
			"Sign your agent card with a hybrid Ed25519 + ML-DSA-65 proof so peers can verify your identity post-quantum today.")
	}
	switch r.AgentCard.Level {
	case CardPQHybridClaimed:
		add("agent-card", "pass", "Hybrid-signed agent card", r.AgentCard.URL+" carries a "+HybridProofAlg+" proof (signatures not verified by this checker)",
			"")
	case CardClassicalOnly:
		add("agent-card", "warn", "Agent card signed classically only", r.AgentCard.URL, "Re-sign the agent card with the "+HybridProofAlg+" proof (packages/core signCard).")
	case CardUnsigned:
		add("agent-card", "warn", "Agent card is unsigned", r.AgentCard.URL, "Sign the agent card with the "+HybridProofAlg+" proof (packages/core signCard).")
	case CardInvalid:
		add("agent-card", "warn", "Agent card unreadable", r.AgentCard.URL+" is not a JSON object with a recognised proof", "Check the agent card's JSON and proof block.")
	default:
		add("agent-card", "info", "No agent card", "Nothing at "+PQCardPath+" or "+strings.Join(A2ACardPaths, ", "),
			"Publish a PQ Agent Card at "+PQCardPath+" so other agents can discover and verify you.")
	}
	if r.AgentArtifacts.AgentManifest.Status != 200 {
		add("agent-manifest", "info", "No agent manifest", "No "+ManifestFile+" found",
			"Agentify the site (challenge MVP profile): publish "+ManifestFile+" in the site folder.")
	}
	order := map[string]int{"fail": 0, "warn": 1, "info": 2, "pass": 3}
	sort.SliceStable(f, func(i, j int) bool { return order[f[i].Severity] < order[f[j].Severity] })
	return f
}

// Recommendations are the fixes of every non-passing finding, in order.
func Recommendations(f []Finding) []string {
	out := []string{}
	for _, x := range f {
		if x.Severity != "pass" && x.Fix != "" {
			out = append(out, x.Fix)
		}
	}
	return out
}
