// Package testkit builds a complete in-process platform (users, sessions, ABAC engine, router) for module tests.
// It is imported by tests only.
package testkit

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"securityplatform/internal/abac"
	"securityplatform/internal/identity"
	"securityplatform/internal/session"
	"securityplatform/internal/web"
)

// Password is the password of every test user.
const Password = "correct horse battery staple"

type Env struct {
	T       *testing.T
	Router  *web.Router
	Handler http.Handler
	Engine  *abac.Engine
	Sink    *abac.MemorySink
	Users   *identity.FileStore
}

// New creates the platform with auth routes registered; register the module under test on Env.Router.
// Users: alice (analyst, soc, ai_consent), nina (analyst, soc, no consent), carol (admin, restricted),
// audrey (auditor), victor (viewer, ai_consent).
func New(t *testing.T) *Env {
	t.Helper()
	users, err := identity.OpenFileStore(filepath.Join(t.TempDir(), "u.json"))
	if err != nil {
		t.Fatal(err)
	}
	hasher := identity.Hasher{Iterations: 1000}
	hash, _ := hasher.Hash(Password)
	for _, u := range []identity.User{
		{ID: "u-alice", Username: "alice", Role: "analyst", Department: "soc", Clearance: "confidential", AIConsent: true},
		{ID: "u-nina", Username: "ninaa", Role: "analyst", Department: "soc", Clearance: "confidential"},
		{ID: "u-root", Username: "carol", Role: "admin", Department: "it", Clearance: "restricted", AIConsent: true},
		{ID: "u-aud", Username: "audrey", Role: "auditor", Department: "soc", Clearance: "confidential"},
		{ID: "u-view", Username: "victor", Role: "viewer", Department: "soc", Clearance: "internal", AIConsent: true},
	} {
		u.PasswordHash = hash
		if err := users.Create(u); err != nil {
			t.Fatal(err)
		}
	}
	sink := &abac.MemorySink{}
	eng := abac.New(sink)
	raw, err := os.ReadFile(findPolicies())
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.LoadJSON(raw); err != nil {
		t.Fatal(err)
	}
	rt := web.NewRouter(web.Deps{
		Users: users, Sessions: session.New(30*time.Minute, 8*time.Hour, 5, 1000), Engine: eng, Hasher: hasher,
		Throttle: identity.NewThrottle(1000, time.Minute, time.Minute, 1000),
		Zones:    web.Zones{Corp: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}},
	})
	rt.RegisterAuth()
	return &Env{t, rt, rt.Handler(), eng, sink, users}
}

func findPolicies() string {
	for _, p := range []string{"../../policies/default.json", "../../../policies/default.json", "../../../../policies/default.json"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "policies/default.json"
}

// Client is a signed-in browser stand-in.
type Client struct {
	E      *Env
	Cookie *http.Cookie
	CSRF   string
	Addr   string
}

// As logs a user in and returns a client with its cookie and CSRF token.
func (e *Env) As(user string) *Client {
	c := &Client{E: e, Addr: "127.0.0.1:4000"}
	rec := c.Do("POST", "/api/auth/login", map[string]string{"username": user, "password": Password}, nil)
	if rec.Code != 200 {
		e.T.Fatalf("login %s: %d %s", user, rec.Code, rec.Body)
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "__Host-sid" {
			c.Cookie = ck
		}
	}
	var out struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	c.CSRF = out.CSRF
	return c
}

// Do sends a request. body may be nil, []byte (raw), string (raw) or any JSON-encodable value.
func (c *Client) Do(method, path string, body any, hdr map[string]string) *httptest.ResponseRecorder {
	var rdr *bytes.Reader
	jsonBody := false
	switch b := body.(type) {
	case nil:
		rdr = bytes.NewReader(nil)
	case []byte:
		rdr = bytes.NewReader(b)
	case string:
		rdr, jsonBody = bytes.NewReader([]byte(b)), true
	default:
		j, _ := json.Marshal(b)
		rdr, jsonBody = bytes.NewReader(j), true
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = c.Addr
	if jsonBody {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Cookie != nil {
		req.AddCookie(c.Cookie)
	}
	if c.CSRF != "" && method != "GET" {
		req.Header.Set("X-CSRF-Token", c.CSRF)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	c.E.Handler.ServeHTTP(rec, req)
	return rec
}
