package check

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// DefaultAllowedPorts are the only ports the public service will probe.
var DefaultAllowedPorts = []int{443, 8443}

// Target is a validated, resolved probe target. Dialing must go to one of
// IPs (never re-resolve Host) so a DNS rebind cannot redirect us inward.
type Target struct {
	Host string       // hostname as given (used for SNI and Host header)
	Port int          // TCP port
	IPs  []netip.Addr // resolved public addresses, IPv4 first
}

// Addr returns host:port for display.
func (t Target) Addr() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// Errors returned by the guard. The HTTP layer maps them to status codes
// (docs/ARCHITECTURE.md 5.1): ErrInvalidURL 400, ErrBlocked 403, ErrDNS 502.
var (
	ErrInvalidURL = errors.New("invalid url")
	ErrBlocked    = errors.New("target not allowed")
	ErrDNS        = errors.New("dns lookup failed")
)

// blockedPrefixes are special-purpose ranges that are never public internet
// hosts (IANA special-purpose registries, RFC 6890 and successors), on top of
// what netip's Is* helpers already cover.
var blockedPrefixes = mustPrefixes(
	"0.0.0.0/8",       // "this network"
	"100.64.0.0/10",   // carrier-grade NAT (RFC 6598)
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1
	"192.88.99.0/24",  // 6to4 relay anycast (deprecated)
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"240.0.0.0/4",     // reserved, includes 255.255.255.255
	"::/96",           // IPv4-compatible IPv6 (deprecated, RFC 4291), embeds IPv4
	"::ffff:0:0:0/96", // SIIT IPv4-translated (RFC 2765), embeds IPv4
	"100::/64",        // discard-only
	"64:ff9b::/96",    // NAT64 (could embed a private IPv4)
	"64:ff9b:1::/48",  // local-use NAT64
	"2001::/32",       // Teredo (embeds IPv4)
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4 (embeds IPv4)
	"fc00::/7",        // unique local, includes AWS IMDS fd00:ec2::254
	"fec0::/10",       // deprecated site-local
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// IsPublicIP reports whether ip is a globally routable unicast address.
// Loopback, private (RFC 1918 / ULA), link-local (incl. 169.254.169.254 cloud
// metadata), multicast, unspecified and special-purpose ranges are rejected.
func IsPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || !ip.IsGlobalUnicast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Guard validates user-supplied URLs before any network access.
type Guard struct {
	AllowedPorts []int
	// AllowPrivate disables the IP checks. Tests only; never set in the service.
	AllowPrivate bool
	Resolver     *net.Resolver
}

// ParseTarget turns user input ("https://host[:port][/path]" or bare
// "host[:port]") into host and port. Only https is accepted.
func (g *Guard) ParseTarget(raw string) (host string, port int, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, fmt.Errorf("%w: url is required", ErrInvalidURL)
	}
	if len(raw) > 2048 {
		return "", 0, fmt.Errorf("%w: url too long", ErrInvalidURL)
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", 0, fmt.Errorf("%w: cannot parse url", ErrInvalidURL)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", 0, fmt.Errorf("%w: only https:// urls can be checked", ErrInvalidURL)
	}
	if u.User != nil {
		return "", 0, fmt.Errorf("%w: credentials in url are not allowed", ErrInvalidURL)
	}
	host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "", 0, fmt.Errorf("%w: missing host", ErrInvalidURL)
	}
	if strings.Contains(host, "%") {
		return "", 0, fmt.Errorf("%w: zoned addresses are not allowed", ErrInvalidURL)
	}
	port = 443
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("%w: bad port", ErrInvalidURL)
		}
	}
	if !g.AllowPrivate && !g.portAllowed(port) {
		return "", 0, fmt.Errorf("%w: port %d not allowed (allowed: %v)", ErrBlocked, port, g.ports())
	}
	if !g.AllowPrivate && (host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local")) {
		return "", 0, fmt.Errorf("%w: internal host names are not allowed", ErrBlocked)
	}
	return host, port, nil
}

func (g *Guard) ports() []int {
	if len(g.AllowedPorts) == 0 {
		return DefaultAllowedPorts
	}
	return g.AllowedPorts
}

func (g *Guard) portAllowed(p int) bool {
	for _, a := range g.ports() {
		if a == p {
			return true
		}
	}
	return false
}

// Resolve validates raw and resolves it. Every resolved address must be public:
// a name that mixes public and private records is refused outright.
func (g *Guard) Resolve(ctx context.Context, raw string) (Target, error) {
	host, port, err := g.ParseTarget(raw)
	if err != nil {
		return Target{}, err
	}
	var addrs []netip.Addr
	if ip, perr := netip.ParseAddr(host); perr == nil {
		addrs = []netip.Addr{ip}
	} else {
		r := g.Resolver
		if r == nil {
			r = net.DefaultResolver
		}
		ips, lerr := r.LookupNetIP(ctx, "ip", host)
		if lerr != nil {
			return Target{}, fmt.Errorf("%w for %s", ErrDNS, host)
		}
		addrs = ips
	}
	if len(addrs) == 0 {
		return Target{}, fmt.Errorf("%w: no addresses for %s", ErrDNS, host)
	}
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if !g.AllowPrivate && !IsPublicIP(a) {
			return Target{}, fmt.Errorf("%w: %s resolves to a non-public address", ErrBlocked, host)
		}
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	return Target{Host: host, Port: port, IPs: append(v4, v6...)}, nil
}

// SiteBase returns the folder part of the input URL path ("/" when none),
// used to look for agent-manifest.json next to the page the user gave.
// "/shop/x" with no extension is treated as the folder "/shop/x/".
func SiteBase(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" || u.Path == "/" {
		return "/"
	}
	p := path.Clean("/" + u.Path)
	if strings.HasSuffix(u.Path, "/") {
		return strings.TrimSuffix(p, "/") + "/"
	}
	last := path.Base(p)
	if strings.Contains(last, ".") {
		p = path.Dir(p)
	}
	if p == "/" {
		return "/"
	}
	return p + "/"
}
