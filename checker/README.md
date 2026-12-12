# PQ TLS readiness checker

Part of PQ Agent Trust. Give it an agent's HTTPS endpoint and it reports whether the connection
is protected against "harvest now, decrypt later": does the server negotiate the hybrid
post-quantum key exchange **X25519MLKEM768** (X25519 + ML-KEM-768, NIST FIPS 203), what a
classical client falls back to, which TLS versions it still accepts, what certificate it
presents, and whether it publishes an agent manifest and a PQ Agent Card.

Browsers cannot see which key exchange group a connection used, so this runs server-side.
Two interfaces, same report: `GET /check?url=` and an MCP endpoint `POST /mcp` with one tool,
`check_pq_readiness` (docs/ARCHITECTURE.md section 5).

## How the probe works

The host is resolved once, every address is checked (see Safety), and one reachable IP is
pinned. All handshakes are fresh (no session resumption) and go to that IP with SNI set to the
host name. They run in parallel, at most 4 at a time.

| Probe | Offers | Answers |
| --- | --- | --- |
| `X25519MLKEM768` | TLS 1.3, `supported_groups` and `key_share` contain only X25519MLKEM768 | If the handshake completes, the server negotiated the hybrid group: there was nothing else to pick |
| `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | TLS 1.3, that group only | Other hybrid groups |
| `X25519` | that group only | Classical baseline |
| classical | X25519, P-256, P-384, P-521 | `classicalFallbackGroup`: what a pre-2024 client gets |
| default | Go's defaults (X25519MLKEM768 first, like current browsers) | `tls` block: version, group, HelloRetryRequest, cipher, ALPN, certificate |
| tls12 / tls11 / tls10 | that version only | `legacy` block |

Then, over the same pinned IP: one GET for the HSTS header, `agent-manifest.json` (in the
folder of the URL given, then at the root), the PQ Agent Card (the manifest's `pq_trust.card`
pointer if present and same-origin, then `/.well-known/pq-agent-card.json`), and the A2A card
(`/.well-known/agent-card.json`, A2A v1.0, then the older `/.well-known/agent.json`). Paths are
constants in `internal/check/artifacts.go`.

The certificate chain is verified separately against the system roots and host name, so a bad
certificate is reported instead of hiding the key exchange result. The checker does **not**
verify agent card signatures: `agentCard.level` is `pq-hybrid-claimed` when the card carries a
`hybrid-ed25519-mldsa65` proof with both signatures, and `verified` is always `false`.
Verification happens client-side with `packages/core` `verifyCard` or `<pq-agent-badge>`.

### Why Go

| Option | Verdict |
| --- | --- |
| Go `crypto/tls` | X25519MLKEM768 since Go 1.24, `ConnectionState.CurveID` since 1.25, SecP256r1MLKEM768 / SecP384r1MLKEM1024 and `ConnectionState.HelloRetryRequest` since 1.26 (checked in `$GOROOT/api/go1.2x.txt`). Go's client drops the standalone X25519 share of a hybrid when X25519 is not in `CurvePreferences`, so a single-group probe really offers one group (`crypto/tls/handshake_client.go`, `clientKeyShares`). One static binary, no output parsing. **Chosen.** |
| OpenSSL 3.5+ `s_client -groups X25519MLKEM768` | Works (prints `Negotiated TLS1.3 group`), but means a subprocess and text parsing per probe. Used only as an independent cross-check in the network tests. |

The module needs Go 1.26+. Local toolchain and Docker image: Go 1.27.

## API

### `GET /check?url=https://host[:port][/path]`

A bare `host` is accepted. Report schema `pq-agent-trust/readiness/v1`:

| Field | Meaning |
| --- | --- |
| `schema`, `checker` | Format id, checker and Go version |
| `target` | `input`, `host`, `port`, pinned `ip` |
| `host`, `checkedAt`, `durationMs`, `reachable` | Summary |
| `tls` | Modern-client handshake: `version`, `negotiatedGroup`, `groupId`, `pqKeyExchange`, `helloRetryRequest`, `cipherSuite`, `alpn` |
| `probes[]` | `{group, id, supported, ms, error?}` for X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519 |
| `legacy` | `tls12`, `tls11`, `tls10` accepted |
| `certificate` | `subject`, `issuer`, `publicKeyAlgorithm`, `keyBits`, `signatureAlgorithm`, `notAfter`, `chainLength`, `pqSignature` (true only for an ML-DSA signed certificate), plus `sigAlg`, `keyAlg` (e.g. `ECDSA P-256`), `daysLeft`, `valid`, `verifyError` |
| `http` | `status`, `hsts`, `hstsMaxAge` of the URL given |
| `agentArtifacts` | `agentManifest {url, status, cors}`, `pqCard {url, status}`, `a2aCard {url, status}` |
| `score`, `scoreBreakdown[]` | 0 to 100, see below |
| `grade` | `pq-ready`, `pq-partial`, `classical`, `unreachable` |
| `findings[]` | `{id, severity (fail, warn, info, pass), title, detail, fix}`, worst first |
| `tlsVersion` | Best version (same as `tls.version`, or the best legacy one) |
| `pqKeyExchange` | `{supported, group, x25519mlkem768}`: any ML-KEM group, which one, and the single-group X25519MLKEM768 result |
| `classicalFallbackGroup` | Group chosen when only classical groups are offered |
| `agentCard` | `{found, url, kind (pq-agent-card or a2a-agent-card), level (pq-hybrid-claimed, classical-only, unsigned, invalid, none), verified: false, name, proofAlg}` |
| `recommendations[]` | The `fix` of every non-passing finding, worst first |

Status codes: `200` report (`Cache-Control: public, max-age=600`, `X-Cache: hit|miss`);
`400 {"error":"invalid_url"}`; `403 {"error":"blocked_target"}`; `429 {"error":"rate_limited"}`
with `Retry-After`; `502 {"error":"handshake_failed"}` or `{"error":"dns_failed"}`;
`503 {"error":"busy"}`; `504 {"error":"timeout"}`. Every error body has `detail`; 502 and 504
for an unreachable host also carry the partial `report`.

Other routes: `GET /healthz` (`ok`), `GET /` (usage).

### `POST /mcp`

Stateless MCP over Streamable HTTP with JSON responses (no SSE, no sessions). Serves both
protocol generations:

- 2024-11-05 to 2025-11-25: `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`.
- 2026-07-28: no handshake; version in `params._meta["io.modelcontextprotocol/protocolVersion"]`,
  `server/discover`, results carry `resultType: "complete"` and server info in `_meta`, list
  results carry `ttlMs` and `cacheScope`. Unknown versions get error `-32022` with HTTP 400.

Tool `check_pq_readiness({url})` returns the report as text content and as `structuredContent`.
Guard, rate-limit and reachability errors come back as `isError: true` with the error JSON, so
the model can read them. MCP calls share the cache and rate limit with `/check`.

```sh
curl -s -X POST localhost:8080/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_pq_readiness","arguments":{"url":"https://cloudflare.com"}}}'
```

## Score and grade

Transport only, 100 points (docs/ARCHITECTURE.md 5.1):

| Part | Points |
| --- | --- |
| PQ key exchange | 60 if X25519MLKEM768 is negotiated when offered alone; 45 if only another ML-KEM group is; 0 otherwise |
| TLS 1.3 | 20 if a modern client negotiates TLS 1.3 |
| No legacy TLS | 10 if TLS 1.0 and 1.1 are both refused |
| HSTS | 10 if `Strict-Transport-Security` has `max-age` > 0 |

The key exchange carries most of the weight because it is the part exposed to "harvest now,
decrypt later" today: recorded traffic can be decrypted once a large quantum computer exists.
The certificate is reported but not scored: it only has to resist forgery at connection time,
and the CA/Browser Forum has not yet allowed ML-DSA in publicly trusted TLS certificates (ballot
still pending in 2026), so every public site would lose the same points. Agent cards are
reported, not scored, because they are verified in the browser.

Grade: `pq-ready` = PQ group supported, TLS 1.3, no TLS 1.0/1.1, no HelloRetryRequest for a
modern client. `pq-partial` = PQ supported but legacy TLS on or HRR needed. `classical` = no
ML-KEM group. `unreachable` = no handshake completed.

## Safety

The service fetches user-supplied URLs, so it is locked down against SSRF and abuse:

- **https only**, no credentials in the URL, only ports **443 and 8443** (`ALLOWED_PORTS`).
- `localhost`, `*.localhost`, `*.local`, `*.internal` are refused before DNS.
- The host is resolved once and **every** address must be public. Refused: loopback, RFC 1918,
  CGNAT 100.64/10, link-local (including cloud metadata 169.254.169.254 and AWS IMDS IPv6
  fd00:ec2::254), unique-local, multicast, unspecified, reserved, documentation and benchmark
  ranges, and IPv4-mapped, NAT64, 6to4 and Teredo forms that could embed a private IPv4.
- Connections go to the **pinned IP** only (no re-resolution, so no DNS rebinding), and a socket
  `Control` hook re-checks the address at connect time.
- HTTP fetches: same-origin https redirects only (max 3), bodies capped at 64 KiB, response
  headers at 32 KiB, proxies ignored, keep-alives off.
- Timeouts: 4 s per connect, 5 s per handshake, 6 s per HTTP fetch, 25 s per check. HTTP server:
  5 s to read headers, 16 KiB max headers, 64 KiB max MCP body.
- Rate limit: token bucket per client IP, 6 fresh checks per minute with a burst of 3
  (`RATE_PER_MINUTE`, `RATE_BURST`); cache hits are free. The demo home page asks about three
  hosts at once on a cold cache, so a public deploy wants a larger burst, for example
  `RATE_PER_MINUTE=30 RATE_BURST=10`, and `TRUST_PROXY=1` behind Cloud Run so that each visitor
  gets a bucket of their own instead of all visitors sharing the proxy's. At most 8 checks at once, concurrent checks of the
  same target share one run, and reachable results are cached 10 minutes per host, port and
  site folder, which also stops the service from being used to hammer one target.
- CORS: `ALLOWED_ORIGINS` (comma-separated). Default `*`, as in docs/ARCHITECTURE.md: responses
  carry no credentials and agent runtimes call from many origins. Set it to the demo origins to
  restrict browser callers. Set `TRUST_PROXY=1` only behind a proxy that appends
  `X-Forwarded-For` (Cloud Run, Fly, nginx), so the rate limit sees real client IPs.
- Docker image is distroless, static, non-root.

## Run

```sh
cd checker
go run ./cmd/pqcheck https://cloudflare.com        # one-off check, JSON to stdout (exit 3 if unreachable)
PORT=8080 go run ./cmd/pqcheck serve                # service
curl 'http://localhost:8080/check?url=https://cloudflare.com'
```

Docker (about 16 MB):

```sh
docker build -t pqcheck checker
docker run --rm -p 8080:8080 -e ALLOWED_ORIGINS=https://your-demo.example pqcheck
```

## Tests

```sh
go test ./...            # offline tests + network tests against real hosts
go test -short ./...     # offline only (or PQCHECK_OFFLINE=1)
go test -race ./...
```

Offline tests start local TLS servers with different settings (Go defaults with X25519MLKEM768,
classical only, SecP256r1MLKEM768 only with HelloRetryRequest, TLS 1.2 only, TLS 1.0 enabled,
a closed port, an agent manifest with a `pq_trust.card` pointer on a subpath) and cover the SSRF
guard, error codes, CORS, rate limit, cache and both MCP protocol generations.

Network tests check `cloudflare.com` and `www.google.com` (PQ) and `github.com` and `amazon.com`
(classical, as observed on Dec 10 2026). Deployments change, so when OpenSSL 3.5+ is installed
(or `PQCHECK_OPENSSL` points to one) each host is cross-checked with
`openssl s_client -groups X25519MLKEM768` at test time, and a host whose status changed is
skipped with a message instead of failing.

## Sample output (real, Dec 10 2026)

Results observed on Dec 10 2026 (UTC Dec 11):

| Host | Grade | Score | Notes |
| --- | --- | --- | --- |
| cloudflare.com | pq-partial | 90 | X25519MLKEM768, but TLS 1.0 and 1.1 still accepted (confirmed with `openssl s_client -tls1`) |
| www.google.com | pq-partial | 80 | X25519MLKEM768, legacy TLS on, no HSTS on `/` |
| github.com | classical | 40 | Refuses the PQ-only handshake, falls back to X25519 |
| amazon.com | classical | 30 | Refuses the PQ-only handshake, falls back to secp384r1, no HSTS |

`GET /check?url=https://cloudflare.com`:

```json
{
  "schema": "pq-agent-trust/readiness/v1",
  "target": {
    "input": "https://cloudflare.com",
    "host": "cloudflare.com",
    "port": 443,
    "ip": "104.16.132.229"
  },
  "host": "cloudflare.com",
  "checkedAt": "2026-12-11T00:48:59Z",
  "durationMs": 908,
  "checker": {
    "version": "0.1.0",
    "go": "go1.27.5"
  },
  "reachable": true,
  "tls": {
    "version": "TLS 1.3",
    "negotiatedGroup": "X25519MLKEM768",
    "groupId": 4588,
    "pqKeyExchange": true,
    "helloRetryRequest": false,
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "alpn": "h2"
  },
  "probes": [
    {
      "group": "X25519MLKEM768",
      "id": 4588,
      "supported": true,
      "ms": 128
    },
    {
      "group": "SecP256r1MLKEM768",
      "id": 4587,
      "supported": false,
      "ms": 131,
      "error": "remote error: tls: handshake failure"
    },
    {
      "group": "SecP384r1MLKEM1024",
      "id": 4589,
      "supported": false,
      "ms": 136,
      "error": "remote error: tls: handshake failure"
    },
    {
      "group": "X25519",
      "id": 29,
      "supported": true,
      "ms": 139
    }
  ],
  "legacy": {
    "tls12": true,
    "tls11": true,
    "tls10": true
  },
  "certificate": {
    "subject": "CN=cloudflare.com",
    "issuer": "CN=WE1,O=Google Trust Services,C=US",
    "publicKeyAlgorithm": "ECDSA",
    "keyBits": 256,
    "signatureAlgorithm": "ECDSA-SHA256",
    "notAfter": "2027-02-01T23:47:08Z",
    "chainLength": 3,
    "pqSignature": false,
    "sigAlg": "ECDSA-SHA256",
    "keyAlg": "ECDSA P-256",
    "daysLeft": 52,
    "valid": true
  },
  "http": {
    "status": 301,
    "hsts": true,
    "hstsMaxAge": 15780000
  },
  "agentArtifacts": {
    "agentManifest": {
      "url": "https://cloudflare.com/agent-manifest.json",
      "status": 0,
      "error": "redirect to another origin (https://www.cloudflare.com/agent-manifest.json) not followed"
    },
    "pqCard": {
      "url": "https://cloudflare.com/.well-known/pq-agent-card.json",
      "status": 0,
      "error": "redirect to another origin (https://www.cloudflare.com/.well-known/pq-agent-card.json) not followed"
    },
    "a2aCard": {
      "url": "https://cloudflare.com/.well-known/agent.json",
      "status": 0,
      "error": "redirect to another origin (https://www.cloudflare.com/.well-known/agent.json) not followed"
    }
  },
  "score": 90,
  "scoreBreakdown": [
    {
      "name": "pq-key-exchange",
      "points": 60,
      "max": 60,
      "detail": "X25519MLKEM768 negotiated"
    },
    {
      "name": "tls13",
      "points": 20,
      "max": 20,
      "detail": "TLS 1.3"
    },
    {
      "name": "no-legacy-tls",
      "points": 0,
      "max": 10,
      "detail": "TLS 1.0 and TLS 1.1 still accepted"
    },
    {
      "name": "hsts",
      "points": 10,
      "max": 10,
      "detail": "max-age=15780000"
    }
  ],
  "grade": "pq-partial",
  "findings": [
    {
      "id": "legacy-tls",
      "severity": "warn",
      "title": "Legacy TLS enabled",
      "detail": "TLS 1.0 and TLS 1.1 still accepted",
      "fix": "Disable TLS 1.0 and 1.1."
    },
    {
      "id": "cert-classical",
      "severity": "info",
      "title": "Certificate is classical",
      "detail": "ECDSA P-256 key, ECDSA-SHA256 signature. Publicly trusted ML-DSA TLS certificates are not allowed yet (CA/Browser Forum ballot still pending in 2026).",
      "fix": "Sign your agent card with a hybrid Ed25519 + ML-DSA-65 proof so peers can verify your identity post-quantum today."
    },
    {
      "id": "agent-card",
      "severity": "info",
      "title": "No agent card",
      "detail": "Nothing at /.well-known/pq-agent-card.json or /.well-known/agent-card.json, /.well-known/agent.json",
      "fix": "Publish a PQ Agent Card at /.well-known/pq-agent-card.json so other agents can discover and verify you."
    },
    {
      "id": "agent-manifest",
      "severity": "info",
      "title": "No agent manifest",
      "detail": "No agent-manifest.json found",
      "fix": "Agentify the site (challenge MVP profile): publish agent-manifest.json in the site folder."
    },
    {
      "id": "kex-pq",
      "severity": "pass",
      "title": "Post-quantum key exchange",
      "detail": "X25519MLKEM768 negotiated when offered alone",
      "fix": ""
    },
    {
      "id": "tls13",
      "severity": "pass",
      "title": "TLS 1.3",
      "detail": "Negotiated by a modern client",
      "fix": ""
    },
    {
      "id": "hsts",
      "severity": "pass",
      "title": "HSTS",
      "detail": "max-age=15780000",
      "fix": ""
    },
    {
      "id": "cert-valid",
      "severity": "pass",
      "title": "Certificate valid",
      "detail": "CN=cloudflare.com, issued by CN=WE1,O=Google Trust Services,C=US",
      "fix": ""
    }
  ],
  "tlsVersion": "TLS 1.3",
  "pqKeyExchange": {
    "supported": true,
    "group": "X25519MLKEM768",
    "x25519mlkem768": true
  },
  "classicalFallbackGroup": "X25519",
  "agentCard": {
    "found": false,
    "level": "none",
    "verified": false
  },
  "recommendations": [
    "Disable TLS 1.0 and 1.1.",
    "Sign your agent card with a hybrid Ed25519 + ML-DSA-65 proof so peers can verify your identity post-quantum today.",
    "Publish a PQ Agent Card at /.well-known/pq-agent-card.json so other agents can discover and verify you.",
    "Agentify the site (challenge MVP profile): publish agent-manifest.json in the site folder."
  ]
}
```

`GET /check?url=https://github.com` (abridged):

```json
{
  "schema": "pq-agent-trust/readiness/v1",
  "target": {
    "input": "https://github.com",
    "host": "github.com",
    "port": 443,
    "ip": "140.82.112.3"
  },
  "tls": {
    "version": "TLS 1.3",
    "negotiatedGroup": "X25519",
    "groupId": 29,
    "pqKeyExchange": false,
    "helloRetryRequest": true,
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "alpn": "h2"
  },
  "probes": [
    {
      "group": "X25519MLKEM768",
      "id": 4588,
      "supported": false,
      "ms": 184,
      "error": "remote error: tls: handshake failure"
    },
    {
      "group": "SecP256r1MLKEM768",
      "id": 4587,
      "supported": false,
      "ms": 214,
      "error": "remote error: tls: handshake failure"
    },
    {
      "group": "SecP384r1MLKEM1024",
      "id": 4589,
      "supported": false,
      "ms": 191,
      "error": "remote error: tls: handshake failure"
    },
    {
      "group": "X25519",
      "id": 29,
      "supported": true,
      "ms": 184
    }
  ],
  "legacy": {
    "tls12": true,
    "tls11": false,
    "tls10": false
  },
  "score": 40,
  "grade": "classical",
  "tlsVersion": "TLS 1.3",
  "pqKeyExchange": {
    "supported": false,
    "group": "",
    "x25519mlkem768": false
  },
  "classicalFallbackGroup": "X25519",
  "recommendations": [
    "Enable X25519MLKEM768. It is on by default in OpenSSL 3.5+, Go 1.24+ and BoringSSL; on nginx built against OpenSSL 3.5+ set ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1.",
    "Prefer X25519MLKEM768 in the server's group list.",
    "Sign your agent card with a hybrid Ed25519 + ML-DSA-65 proof so peers can verify your identity post-quantum today.",
    "Publish a PQ Agent Card at /.well-known/pq-agent-card.json so other agents can discover and verify you.",
    "Agentify the site (challenge MVP profile): publish agent-manifest.json in the site folder."
  ]
}
```

## License

Apache-2.0, same as the rest of PQ Agent Trust.
