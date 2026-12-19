package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"securityplatform/internal/identity"
)

func testCfg(t *testing.T) config {
	return config{
		UsersPath: filepath.Join(t.TempDir(), "users.json"), PoliciesPath: "../../policies/default.json",
		AuditLog: filepath.Join(t.TempDir(), "audit.jsonl"), CorpCIDRs: "127.0.0.0/8", Hasher: identity.Hasher{Iterations: 1000}, Getenv: func(string) string { return "" },
	}
}

func TestAppStartsWithHealthAndNoUsers(t *testing.T) {
	a, err := newApp(testCfg(t))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	rec := httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	a.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/audit", nil))
	if rec.Code != 401 {
		t.Fatalf("protected route without session: %d", rec.Code)
	}
}

func TestAuditLogFileIsPrivateAndReceivesDenials(t *testing.T) {
	cfg := testCfg(t)
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/audit", nil)
	req.RemoteAddr = "127.0.0.1:1"
	a.Handler.ServeHTTP(rec, req)
	a.Close()
	st, err := os.Stat(cfg.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("audit log must be private, mode %v", st.Mode())
	}
	data, _ := os.ReadFile(cfg.AuditLog)
	if !strings.Contains(string(data), `"audit.read"`) || !strings.Contains(string(data), `"allowed":false`) {
		t.Fatalf("denied anonymous attempt must be audited: %q", data)
	}
}

func TestBadConfigFailsClosed(t *testing.T) {
	for name, mut := range map[string]func(*config){
		"missing policies": func(c *config) { c.PoliciesPath = "nope.json" },
		"bad cidr":         func(c *config) { c.CorpCIDRs = "zzz" },
		"bad vpn cidr":     func(c *config) { c.VPNCIDRs = "1.2.3.4/99" },
		"audit dir":        func(c *config) { c.AuditLog = t.TempDir() },
	} {
		cfg := testCfg(t)
		mut(&cfg)
		if a, err := newApp(cfg); err == nil {
			a.Close()
			t.Errorf("%s: must fail to start", name)
		}
	}
	cfg := testCfg(t)
	bad := filepath.Join(t.TempDir(), "p.json")
	os.WriteFile(bad, []byte(`{"policies":[{"id":"x","effect":"allow-all"}]}`), 0o600)
	cfg.PoliciesPath = bad
	if _, err := newApp(cfg); err == nil {
		t.Error("invalid policy file must refuse to start")
	}
}

func TestProvidersComeFromEnvironmentOnly(t *testing.T) {
	cfg := testCfg(t)
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	if len(a.Providers) != 0 {
		t.Fatalf("no keys, no providers: %d", len(a.Providers))
	}
	cfg.Getenv = func(k string) string {
		if k == "GROQ_API_KEY" {
			return "test-key-not-real"
		}
		return ""
	}
	a, err = newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if len(a.Providers) != 1 || a.Providers[0].Name() != "groq" {
		t.Fatalf("%v", a.Providers)
	}
}

func TestLogRoutesAreRegisteredAndProtected(t *testing.T) {
	a, err := newApp(testCfg(t))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	want := map[string]bool{"POST /api/logs": false, "POST /api/logs/{id}/ask": false, "POST /api/logs/{id}/execute": false, "POST /api/logs/{id}/rows": false}
	for _, ri := range a.Router.Routes() {
		if _, ok := want[ri.Pattern]; ok {
			want[ri.Pattern] = ri.Kind == "abac"
		}
	}
	for p, ok := range want {
		if !ok {
			t.Errorf("%s must be registered as an ABAC route", p)
		}
	}
}
