// Command server is the single binary of the Security Operations Platform.
// Phase 2: identity, sessions and ABAC-protected routing. Product modules are added in later phases.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"securityplatform/internal/abac"
	"securityplatform/internal/identity"
	"securityplatform/internal/session"
	"securityplatform/internal/web"
)

type config struct {
	Addr, UsersPath, PoliciesPath, AuditLog, CorpCIDRs, VPNCIDRs string
	CookieInsecure                                               bool
	Hasher                                                       identity.Hasher
}

// app bundles what the process needs; tests build it without opening a port.
type app struct {
	Handler http.Handler
	Router  *web.Router
	Users   *identity.FileStore
	Engine  *abac.Engine
	closers []func()
}

func (a *app) Close() {
	for _, c := range a.closers {
		c()
	}
}

func newApp(cfg config) (*app, error) {
	corp, err := web.ParseCIDRs(cfg.CorpCIDRs)
	if err != nil {
		return nil, err
	}
	vpn, err := web.ParseCIDRs(cfg.VPNCIDRs)
	if err != nil {
		return nil, err
	}
	users, err := identity.OpenFileStore(cfg.UsersPath)
	if err != nil {
		return nil, fmt.Errorf("users: %w", err)
	}
	a := &app{Users: users}
	ring := abac.NewRingSink(2000)
	sinks := abac.MultiSink{ring}
	if cfg.AuditLog != "" {
		f, err := os.OpenFile(cfg.AuditLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("audit log: %w", err)
		}
		a.closers = append(a.closers, func() { _ = f.Close() })
		sinks = append(sinks, abac.NewJSONLSink(f))
	}
	eng := abac.New(sinks)
	raw, err := os.ReadFile(cfg.PoliciesPath)
	if err != nil {
		return nil, fmt.Errorf("policies: %w", err)
	}
	if err := eng.LoadJSON(raw); err != nil {
		return nil, fmt.Errorf("policies: %w", err)
	}
	a.Engine = eng
	rt := web.NewRouter(web.Deps{
		Users: users, Sessions: session.New(30*time.Minute, 8*time.Hour, 5, 10000), Engine: eng, Audit: sinks,
		Hasher: cfg.Hasher, Throttle: identity.NewThrottle(5, 10*time.Minute, 15*time.Minute, 10000),
		Zones: web.Zones{Corp: corp, VPN: vpn}, CookieInsecure: cfg.CookieInsecure, Recent: ring.Recent,
	})
	rt.RegisterAuth()
	a.Router, a.Handler = rt, rt.Handler()
	return a, nil
}

func main() {
	var cfg config
	flag.StringVar(&cfg.Addr, "addr", "127.0.0.1:8080", "listen address")
	flag.StringVar(&cfg.UsersPath, "users", "data/users.json", "user store (create users with cmd/useradd)")
	flag.StringVar(&cfg.PoliciesPath, "policies", "policies/default.json", "ABAC policy file")
	flag.StringVar(&cfg.AuditLog, "audit-log", "", "append audit events (JSON lines, mode 0600) to this file")
	flag.StringVar(&cfg.CorpCIDRs, "corp-cidrs", "127.0.0.0/8,::1/128", "client networks treated as zone corp")
	flag.StringVar(&cfg.VPNCIDRs, "vpn-cidrs", "", "client networks treated as zone vpn")
	flag.BoolVar(&cfg.CookieInsecure, "cookie-insecure", false, "development only: plain-HTTP cookie without Secure/__Host-")
	flag.Parse()

	a, err := newApp(cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()
	if len(a.Users.List()) == 0 {
		log.Printf("WARNING: no users in %s; create one with: go run ./cmd/useradd -users %s -username NAME -role admin -department it -clearance restricted", cfg.UsersPath, cfg.UsersPath)
	}
	srv := &http.Server{
		Addr: cfg.Addr, Handler: a.Handler,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Printf("listening on http://%s (policies: %d, users: %d)", srv.Addr, a.Engine.PolicyCount(), len(a.Users.List()))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
