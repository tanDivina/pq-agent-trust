// Command pqcheck is the PQ Agent Trust readiness checker.
//
//	pqcheck serve                 run the HTTP service (GET /check?url=..., POST /mcp)
//	pqcheck https://example.com   check one host and print the JSON report
//
// Environment (serve):
//
//	PORT / ADDR       listen address, default :8080
//	ALLOWED_ORIGINS   comma-separated CORS origins (default "*")
//	ALLOWED_PORTS     comma-separated target ports, default 443,8443
//	RATE_PER_MINUTE   fresh checks per client IP per minute, default 6
//	RATE_BURST        how many fresh checks one client IP may start at once, default 3
//	TRUST_PROXY       1 to read the client IP from X-Forwarded-For (behind a proxy only)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tanDivina/pq-agent-trust/checker/internal/check"
	"github.com/tanDivina/pq-agent-trust/checker/internal/server"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pqcheck serve | pqcheck https://host[:port]")
		os.Exit(2)
	}
	guard := &check.Guard{AllowedPorts: envPorts()}
	checker := &check.Checker{Guard: guard}

	if os.Args[1] != "serve" {
		rep, err := checker.Check(context.Background(), os.Args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		defer func() {
			if !rep.Reachable {
				os.Exit(3)
			}
		}()
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}

	origins := []string{"*"}
	if v := strings.TrimSpace(os.Getenv("ALLOWED_ORIGINS")); v != "" {
		origins = splitTrim(v)
	}
	rate, _ := strconv.ParseFloat(os.Getenv("RATE_PER_MINUTE"), 64)
	burst, _ := strconv.ParseFloat(os.Getenv("RATE_BURST"), 64)
	h := server.New(server.Config{
		Checker:        checker,
		AllowedOrigins: origins,
		RatePerMinute:  rate,
		Burst:          burst,
		TrustProxy:     os.Getenv("TRUST_PROXY") == "1",
	})
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":" + firstNonEmpty(os.Getenv("PORT"), "8080")
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		log.Printf("pqcheck listening on %s (origins %v, ports %v)", addr, origins, guard.AllowedPorts)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func envPorts() []int {
	v := os.Getenv("ALLOWED_PORTS")
	if v == "" {
		return check.DefaultAllowedPorts
	}
	var out []int
	for _, s := range splitTrim(v) {
		if p, err := strconv.Atoi(s); err == nil && p > 0 && p < 65536 {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return check.DefaultAllowedPorts
	}
	return out
}

func splitTrim(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
