// Command server is the single binary of the Security Operations Platform.
// Identity, sessions, ABAC-protected routing, log/email/batch modules and the built frontend.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"securityplatform/internal/abac"
	"securityplatform/internal/email"
	emailanalysis "securityplatform/internal/email/analysis"
	"securityplatform/internal/email/llm"
	"securityplatform/internal/emailbatch"
	"securityplatform/internal/identity"
	"securityplatform/internal/logs"
	"securityplatform/internal/logs/ai"
	"securityplatform/internal/logs/quota"
	"securityplatform/internal/session"
	"securityplatform/internal/web"
)

type config struct {
	Addr, UsersPath, PoliciesPath, AuditLog, CorpCIDRs, VPNCIDRs string
	CookieInsecure                                               bool
	Hasher                                                       identity.Hasher
	// Getenv supplies AI keys and quota settings (default os.Getenv). Tests pass their own.
	Getenv func(string) string
	// HTTPClient is used for AI providers (default: a client with conservative transport timeouts).
	HTTPClient *http.Client
	// MaxUpload bounds one log upload in bytes (default 256 MiB).
	MaxUpload int64
	// StaticDir is the built frontend directory (frontend/dist). Empty: API only.
	StaticDir string
}

// loadDotEnv reads KEY=VALUE lines without overriding variables that are already set. Values are never logged.
func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set && k != "" {
			os.Setenv(k, v)
		}
	}
}

// emailAnalyzer builds the phishing model clients from the same keys as the log module (Groq first, then
// OpenRouter). It returns nil when no key is set: the email module then runs local link checks only.
func emailAnalyzer(get func(string) string) emailanalysis.Analyzer {
	or := func(v, d string) string {
		if v != "" {
			return v
		}
		return d
	}
	var as []emailanalysis.Analyzer
	if k := get("GROQ_API_KEY"); k != "" {
		as = append(as, llm.NewGroq(k, or(get("GROQ_MODEL"), "openai/gpt-oss-120b"), or(get("GROQ_ENDPOINT"), "https://api.groq.com/openai/v1/chat/completions")))
	}
	if k := get("OPENROUTER_API_KEY"); k != "" {
		as = append(as, llm.NewOpenRouter(k, or(get("OPENROUTER_MODEL"), "google/gemma-4-26b-a4b-it:free"), or(get("OPENROUTER_ENDPOINT"), "https://openrouter.ai/api/v1/chat/completions")))
	}
	if len(as) == 0 {
		return nil
	}
	return email.Chain(as...)
}

func envInt(get func(string) string, k string, d int64) int64 {
	if n, err := strconv.ParseInt(get(k), 10, 64); err == nil && n >= 0 {
		return n
	}
	return d
}

// app bundles what the process needs; tests build it without opening a port.
type app struct {
	Handler http.Handler
	Router  *web.Router
	Users   *identity.FileStore
	Engine  *abac.Engine
	closers []func()
	// Providers are the AI providers found in the environment (possibly none: offline translator only).
	Providers []ai.Provider
	client    *http.Client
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
	if cfg.Getenv == nil {
		cfg.Getenv = os.Getenv
	}
	window, err := time.ParseDuration(cfg.Getenv("AI_WINDOW"))
	if err != nil || window <= 0 {
		window = time.Hour
	}
	q := quota.New(quota.Limits{
		MaxCalls: envInt(cfg.Getenv, "AI_MAX_CALLS", 200), MaxTokens: envInt(cfg.Getenv, "AI_MAX_TOKENS", 300000),
		UserCalls: envInt(cfg.Getenv, "AI_USER_CALLS", 30), UserTokens: envInt(cfg.Getenv, "AI_USER_TOKENS", 60000), Window: window,
	})
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
			MaxIdleConns: 20, IdleConnTimeout: 5 * time.Minute,
		}}
	}
	a.Providers = ai.FromEnv(cfg.Getenv, client)
	a.client = client
	rt := web.NewRouter(web.Deps{
		Users: users, Sessions: session.New(30*time.Minute, 8*time.Hour, 5, 10000), Engine: eng, Audit: sinks,
		Hasher: cfg.Hasher, Throttle: identity.NewThrottle(5, 10*time.Minute, 15*time.Minute, 10000),
		Zones: web.Zones{Corp: corp, VPN: vpn}, CookieInsecure: cfg.CookieInsecure, Recent: ring.Recent,
	})
	rt.RegisterAuth()
	(&logs.Module{
		Store: logs.NewStore(4), Quota: q, MaxUpload: cfg.MaxUpload,
		Translator: &ai.Translator{Providers: a.Providers, Quota: q, Total: 7 * time.Second},
		Offline:    &ai.Translator{Quota: q},
	}).Register(rt)
	emailAI := emailAnalyzer(cfg.Getenv)
	(&email.Module{AI: emailAI}).Register(rt)
	(&emailbatch.Module{AI: emailAI}).Register(rt)
	if cfg.StaticDir != "" {
		if st, err := os.Stat(cfg.StaticDir); err == nil && st.IsDir() {
			rt.Static(cfg.StaticDir)
		} else {
			log.Printf("WARNING: static dir %s not found; serving API only (build the frontend first)", cfg.StaticDir)
		}
	}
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
	flag.StringVar(&cfg.StaticDir, "static", "../frontend/dist", "built frontend directory to serve (empty: API only)")
	envFile := flag.String("env", ".env", "dotenv file with AI provider keys (never committed)")
	flag.Parse()
	loadDotEnv(*envFile)

	a, err := newApp(cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()
	names := make([]string, len(a.Providers))
	for i, p := range a.Providers {
		names[i] = p.Name()
	}
	ai.WarmUp(context.Background(), a.client, a.Providers)
	log.Printf("AI providers (in order): %v", names)
	if len(a.Providers) == 0 {
		log.Printf("no API keys found: log questions use the offline rule-based translator only")
	}
	if len(a.Users.List()) == 0 {
		log.Printf("WARNING: no users in %s; create one with: go run ./cmd/useradd -users %s -username NAME -role admin -department it -clearance restricted", cfg.UsersPath, cfg.UsersPath)
	}
	srv := &http.Server{
		Addr: cfg.Addr, Handler: a.Handler,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 30 * time.Second,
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
