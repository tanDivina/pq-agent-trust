// Package server exposes the checker over HTTP (GET /check) and MCP (POST /mcp).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tanDivina/pq-agent-trust/checker/internal/check"
)

// Config controls the HTTP service.
type Config struct {
	Checker *check.Checker
	// AllowedOrigins for CORS. Default ["*"]: responses carry no credentials or
	// private data, and agent runtimes call from many origins. Set a list to
	// restrict browser callers to the demo origins.
	AllowedOrigins []string
	// RatePerMinute is the sustained number of fresh checks per client IP
	// (default 6) and Burst the bucket size (default 3). Cache hits are free.
	RatePerMinute float64
	Burst         float64
	// MaxConcurrent caps simultaneous checks across all clients (default 8).
	MaxConcurrent int
	// CacheTTL reuses a report for the same host:port (default 10 min, <0
	// disables), which also stops the service from hammering one target.
	CacheTTL time.Duration
	// TrustProxy takes the client IP from the last X-Forwarded-For entry.
	// Enable only behind a proxy that appends it (Cloud Run, Fly, nginx).
	TrustProxy bool
	Now        func() time.Time
}

// Server is an http.Handler.
type Server struct {
	cfg      Config
	mux      *http.ServeMux
	sem      chan struct{}
	mu       sync.Mutex
	limit    map[string]*bucket
	cache    map[string]cached
	inflight map[string]*call
}

type bucket struct {
	tokens float64
	last   time.Time
}

type cached struct {
	report *check.Report
	at     time.Time
}

type call struct {
	done chan struct{}
	rep  *check.Report
	err  error
}

// New builds the handler.
func New(cfg Config) *Server {
	if cfg.RatePerMinute <= 0 {
		cfg.RatePerMinute = 6
	}
	if cfg.Burst <= 0 {
		cfg.Burst = 3
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 8
	}
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = 10 * time.Minute
	}
	if len(cfg.AllowedOrigins) == 0 {
		cfg.AllowedOrigins = []string{"*"}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Server{
		cfg:      cfg,
		mux:      http.NewServeMux(),
		sem:      make(chan struct{}, cfg.MaxConcurrent),
		limit:    map[string]*bucket{},
		cache:    map[string]cached{},
		inflight: map[string]*call{},
	}
	s.mux.HandleFunc("GET /check", s.handleCheck)
	s.mux.HandleFunc("POST /mcp", s.handleMCP)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok"))
	})
	s.mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"service": "pq-agent-trust readiness checker " + check.Version,
			"check":   "GET /check?url=https://host[:port]",
			"mcp":     "POST /mcp (tool check_pq_readiness)",
			"source":  "https://github.com/tanDivina/pq-agent-trust/tree/main/checker",
		})
	})
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	if origin := r.Header.Get("Origin"); origin != "" {
		h.Add("Vary", "Origin")
		if allow := s.allowOrigin(origin); allow != "" {
			h.Set("Access-Control-Allow-Origin", allow)
			h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Content-Type, Accept, Mcp-Protocol-Version, Mcp-Session-Id, Mcp-Method, Mcp-Name")
			h.Set("Access-Control-Max-Age", "600")
		}
	}
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) allowOrigin(o string) string {
	for _, a := range s.cfg.AllowedOrigins {
		if a == "*" {
			return "*"
		}
		if strings.EqualFold(a, o) {
			return o
		}
	}
	return ""
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// allow is a token bucket per client IP.
func (s *Server) allow(ip string) (bool, time.Duration) {
	now := s.cfg.Now()
	perSec := s.cfg.RatePerMinute / 60
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.limit) > 10000 { // drop idle buckets so memory stays bounded
		for k, b := range s.limit {
			if now.Sub(b.last) > 10*time.Minute {
				delete(s.limit, k)
			}
		}
	}
	b, ok := s.limit[ip]
	if !ok {
		b = &bucket{tokens: s.cfg.Burst, last: now}
		s.limit[ip] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * perSec
	if b.tokens > s.cfg.Burst {
		b.tokens = s.cfg.Burst
	}
	b.last = now
	if b.tokens < 1 {
		return false, time.Duration((1 - b.tokens) / perSec * float64(time.Second))
	}
	b.tokens--
	return true, 0
}

func (s *Server) cacheGet(key string) *check.Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cache[key]
	if !ok || s.cfg.Now().Sub(c.at) > s.cfg.CacheTTL {
		delete(s.cache, key)
		return nil
	}
	return c.report
}

func (s *Server) cachePut(key string, r *check.Report) {
	if s.cfg.CacheTTL < 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) > 2000 {
		s.cache = map[string]cached{}
	}
	s.cache[key] = cached{report: r, at: s.cfg.Now()}
}

// apiError is an error with an HTTP status and a stable code (ARCHITECTURE 5.1).
type apiError struct {
	Status     int
	Code       string
	Detail     string
	RetryAfter int
	Report     *check.Report
}

func (e *apiError) Error() string { return e.Code + ": " + e.Detail }

// run is the shared path for /check and the MCP tool: validate, cache, rate
// limit, concurrency limit, de-duplicate concurrent checks of one target.
func (s *Server) run(ctx context.Context, clientIP, raw string) (*check.Report, bool, *apiError) {
	host, port, err := s.cfg.Checker.Guard.ParseTarget(raw)
	if err != nil {
		return nil, false, guardErr(err)
	}
	// The cache key includes the input path because artifacts depend on it.
	key := net.JoinHostPort(host, strconv.Itoa(port)) + "|" + check.SiteBase(raw)
	if rep := s.cacheGet(key); rep != nil {
		return rep, true, nil
	}
	if ok, wait := s.allow(clientIP); !ok {
		return nil, false, &apiError{Status: http.StatusTooManyRequests, Code: "rate_limited",
			Detail: "too many checks from this address, try again shortly", RetryAfter: int(wait.Seconds()) + 1}
	}
	s.mu.Lock()
	if c, ok := s.inflight[key]; ok {
		s.mu.Unlock()
		select {
		case <-c.done:
			return finishRun(c.rep, c.err)
		case <-ctx.Done():
			return nil, false, &apiError{Status: http.StatusGatewayTimeout, Code: "timeout", Detail: "request cancelled"}
		}
	}
	select {
	case s.sem <- struct{}{}:
	default:
		s.mu.Unlock()
		return nil, false, &apiError{Status: http.StatusServiceUnavailable, Code: "busy", Detail: "too many checks in progress", RetryAfter: 5}
	}
	c := &call{done: make(chan struct{})}
	s.inflight[key] = c
	s.mu.Unlock()

	// Detached from the client so a finished report still lands in the cache;
	// the Checker's own TotalTimeout bounds it.
	c.rep, c.err = s.cfg.Checker.Check(context.WithoutCancel(ctx), raw)
	<-s.sem
	if c.err == nil && c.rep.Reachable {
		s.cachePut(key, c.rep)
	}
	s.mu.Lock()
	delete(s.inflight, key)
	s.mu.Unlock()
	close(c.done)
	return finishRun(c.rep, c.err)
}

func finishRun(rep *check.Report, err error) (*check.Report, bool, *apiError) {
	if err != nil {
		return nil, false, guardErr(err)
	}
	if !rep.Reachable {
		if rep.TimedOut {
			return nil, false, &apiError{Status: http.StatusGatewayTimeout, Code: "timeout", Detail: strings.Join(rep.Errors, "; "), Report: rep}
		}
		return nil, false, &apiError{Status: http.StatusBadGateway, Code: "handshake_failed", Detail: strings.Join(rep.Errors, "; "), Report: rep}
	}
	return rep, false, nil
}

func guardErr(err error) *apiError {
	switch {
	case errors.Is(err, check.ErrInvalidURL):
		return &apiError{Status: http.StatusBadRequest, Code: "invalid_url", Detail: err.Error()}
	case errors.Is(err, check.ErrBlocked):
		return &apiError{Status: http.StatusForbidden, Code: "blocked_target", Detail: err.Error()}
	case errors.Is(err, check.ErrDNS):
		return &apiError{Status: http.StatusBadGateway, Code: "dns_failed", Detail: err.Error()}
	case errors.Is(err, context.DeadlineExceeded):
		return &apiError{Status: http.StatusGatewayTimeout, Code: "timeout", Detail: "check timed out"}
	}
	return &apiError{Status: http.StatusBadGateway, Code: "check_failed", Detail: err.Error()}
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	rep, hit, aerr := s.run(r.Context(), s.clientIP(r), r.URL.Query().Get("url"))
	if aerr != nil {
		w.Header().Set("Cache-Control", "no-store")
		if aerr.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(aerr.RetryAfter))
		}
		body := map[string]any{"error": aerr.Code, "detail": aerr.Detail}
		if aerr.Report != nil {
			body["report"] = aerr.Report
		}
		writeJSON(w, aerr.Status, body)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=600")
	if hit {
		w.Header().Set("X-Cache", "hit")
	} else {
		w.Header().Set("X-Cache", "miss")
	}
	writeJSON(w, http.StatusOK, rep)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
