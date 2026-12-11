package check

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// PQGroup is the hybrid key exchange the checker tests for first: X25519 +
// ML-KEM-768 (FIPS 203), IANA TLS group 0x11EC (4588), the default PQ group in
// current Chrome, Firefox, Safari, Go (1.24+) and OpenSSL (3.5+).
const PQGroup = tls.X25519MLKEM768

// otherPQGroups are probed one at a time after PQGroup.
var otherPQGroups = []tls.CurveID{tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// classicalGroups is what a pre-2024 client offers.
var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

// IsPQGroup reports whether id is a post-quantum (hybrid or pure ML-KEM) group.
func IsPQGroup(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, mlkem1024:
		return true
	}
	return false
}

// mlkem1024 is pure ML-KEM-1024 (IANA 0x0202), named tls.MLKEM1024 from Go 1.27.
// It is only recognised when a server picks it, not probed.
const mlkem1024 tls.CurveID = 0x0202

// GroupName returns the IANA name of a TLS group, or "" for none.
func GroupName(id tls.CurveID) string {
	switch id {
	case 0:
		return ""
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case mlkem1024:
		return "MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "secp256r1"
	case tls.CurveP384:
		return "secp384r1"
	case tls.CurveP521:
		return "secp521r1"
	}
	return "0x" + strconv.FormatUint(uint64(id), 16)
}

// VersionName formats a TLS version as in docs/ARCHITECTURE.md ("TLS 1.3").
func VersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	case 0:
		return ""
	}
	return fmt.Sprintf("0x%04x", v)
}

// dialPinned opens TCP to one of t.IPs (preferred first), never re-resolving
// the host name. A socket-level Control hook re-checks the final address so a
// bug elsewhere still cannot reach an internal IP.
func (c *Checker) dialPinned(ctx context.Context, t Target, preferred netip.Addr) (net.Conn, netip.Addr, error) {
	ips := t.IPs
	if preferred.IsValid() {
		ips = append([]netip.Addr{preferred}, ips...)
	}
	d := &net.Dialer{
		Timeout: c.dialTimeout(),
		Control: func(network, address string, _ syscall.RawConn) error {
			if c.Guard.AllowPrivate {
				return nil
			}
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !IsPublicIP(ap.Addr()) {
				return fmt.Errorf("%w: refusing to connect to %s", ErrBlocked, address)
			}
			return nil
		},
	}
	var lastErr error
	tried := map[netip.Addr]bool{}
	for _, ip := range ips {
		if tried[ip] {
			continue
		}
		tried[ip] = true
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(t.Port)))
		if err == nil {
			return conn, ip, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no address to dial")
	}
	return nil, netip.Addr{}, lastErr
}

// hsSpec describes one probe handshake.
type hsSpec struct {
	groups         []tls.CurveID // nil = Go's default (modern client)
	minVer, maxVer uint16
}

// handshake runs one fresh TLS handshake (no session resumption) offering
// exactly spec.groups and returns the negotiated state. With a single group,
// supported_groups and key_share carry only that group (Go drops the
// standalone X25519 share of a hybrid when X25519 is not in CurvePreferences).
func (c *Checker) handshake(ctx context.Context, t Target, ip netip.Addr, spec hsSpec) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, c.handshakeTimeout())
	defer cancel()
	raw, _, err := c.dialPinned(ctx, t, ip)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(c.handshakeTimeout()))
	cfg := &tls.Config{
		ServerName:       t.Host,
		MinVersion:       spec.minVer,
		MaxVersion:       spec.maxVer,
		CurvePreferences: spec.groups,
		// The chain is verified separately (certInfo) so that a bad
		// certificate is reported instead of hiding the key exchange result.
		InsecureSkipVerify: true, //nolint:gosec // see comment above
		NextProtos:         []string{"h2", "http/1.1"},
	}
	if spec.minVer < tls.VersionTLS12 {
		// Go's defaults drop the CBC suites old servers need; offer every
		// suite Go implements so the legacy probes are meaningful.
		for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			cfg.CipherSuites = append(cfg.CipherSuites, cs.ID)
		}
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return tls.ConnectionState{}, err
	}
	st := conn.ConnectionState()
	_ = conn.Close()
	return st, nil
}

// CertInfo describes the server's leaf certificate. Field names follow
// docs/ARCHITECTURE.md 5.1; sigAlg/keyAlg are short aliases kept for the
// original task contract.
type CertInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	PublicKeyAlgorithm string    `json:"publicKeyAlgorithm"`
	KeyBits            int       `json:"keyBits"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	NotAfter           time.Time `json:"notAfter"`
	ChainLength        int       `json:"chainLength"`
	// PQSignature is true only if the certificate itself is signed with ML-DSA.
	PQSignature bool   `json:"pqSignature"`
	SigAlg      string `json:"sigAlg"`
	KeyAlg      string `json:"keyAlg"` // e.g. "ECDSA P-256", "RSA", "ML-DSA-65"
	DaysLeft    int    `json:"daysLeft"`
	Valid       bool   `json:"valid"`
	VerifyError string `json:"verifyError,omitempty"`
}

// ML-DSA OIDs from NIST CSOR (id-ml-dsa-44/65/87).
var mldsaOIDs = map[string]string{
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

type rawCert struct {
	TBS    asn1.RawValue
	SigAlg pkix.AlgorithmIdentifier
	Sig    asn1.BitString
}

type rawSPKI struct {
	Alg pkix.AlgorithmIdentifier
	Key asn1.BitString
}

func (c *Checker) certInfo(chain []*x509.Certificate, host string, now time.Time) CertInfo {
	if len(chain) == 0 {
		return CertInfo{VerifyError: "server sent no certificate"}
	}
	leaf := chain[0]
	ci := CertInfo{
		Subject:            leaf.Subject.String(),
		Issuer:             leaf.Issuer.String(),
		PublicKeyAlgorithm: leaf.PublicKeyAlgorithm.String(),
		SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		NotAfter:           leaf.NotAfter.UTC(),
		ChainLength:        len(chain),
		DaysLeft:           int(leaf.NotAfter.Sub(now).Hours() / 24),
	}
	ci.KeyAlg = ci.PublicKeyAlgorithm
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		ci.KeyBits = k.N.BitLen()
	case *ecdsa.PublicKey:
		ci.KeyBits = k.Curve.Params().BitSize
		ci.KeyAlg = "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		ci.KeyBits = 256
	}
	// Go's x509 does not name ML-DSA certificates; read the OIDs directly.
	var rc rawCert
	if _, err := asn1.Unmarshal(leaf.Raw, &rc); err == nil {
		if name, ok := mldsaOIDs[rc.SigAlg.Algorithm.String()]; ok {
			ci.SignatureAlgorithm, ci.PQSignature = name, true
		}
	}
	var spki rawSPKI
	if _, err := asn1.Unmarshal(leaf.RawSubjectPublicKeyInfo, &spki); err == nil {
		if name, ok := mldsaOIDs[spki.Alg.Algorithm.String()]; ok {
			ci.PublicKeyAlgorithm, ci.KeyAlg = name, name
		}
	}
	ci.SigAlg = ci.SignatureAlgorithm
	opts := x509.VerifyOptions{
		DNSName:       host,
		Roots:         c.RootCAs,
		Intermediates: x509.NewCertPool(),
		CurrentTime:   now,
	}
	for _, ic := range chain[1:] {
		opts.Intermediates.AddCert(ic)
	}
	if _, err := leaf.Verify(opts); err != nil {
		ci.VerifyError = err.Error()
	} else {
		ci.Valid = true
	}
	return ci
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
