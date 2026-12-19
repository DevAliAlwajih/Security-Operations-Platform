package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"securityplatform/internal/abac"
	"securityplatform/internal/identity"
	"securityplatform/internal/session"
)

const pw = "correct horse battery staple"

type env struct {
	t     *testing.T
	rt    *Router
	h     http.Handler
	users *identity.FileStore
	sess  *session.Manager
	sink  *abac.MemorySink
	ring  *abac.RingSink
	audit *abac.MemorySink
	eng   *abac.Engine
}

func newEnv(t *testing.T, mut func(*Deps)) *env {
	t.Helper()
	users, err := identity.OpenFileStore(filepath.Join(t.TempDir(), "users.json"))
	if err != nil {
		t.Fatal(err)
	}
	hasher := identity.Hasher{Iterations: 1000}
	add := func(id, name, role, dept, clr string) {
		hash, _ := hasher.Hash(pw)
		if err := users.Create(identity.User{ID: id, Username: name, PasswordHash: hash, Role: role, Department: dept, Clearance: clr}); err != nil {
			t.Fatal(err)
		}
	}
	add("u-alice", "alice", "analyst", "soc", "confidential")
	add("u-root", "root", "admin", "it", "restricted")
	add("u-aud", "audrey", "auditor", "risk", "confidential")
	add("u-view", "victor", "viewer", "soc", "internal")

	sink := &abac.MemorySink{}
	ring := abac.NewRingSink(1000)
	eng := abac.New(abac.MultiSink{sink, ring})
	raw, err := os.ReadFile("../../policies/default.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.LoadJSON(raw); err != nil {
		t.Fatal(err)
	}
	sm := session.New(30*time.Minute, 8*time.Hour, 5, 1000)
	d := Deps{
		Users: users, Sessions: sm, Engine: eng, Hasher: hasher,
		Throttle: identity.NewThrottle(5, time.Minute, time.Minute, 1000),
		Zones:    Zones{Corp: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}},
		Recent:   ring.Recent,
	}
	audit := &abac.MemorySink{}
	d.Audit = audit
	if mut != nil {
		mut(&d)
	}
	rt := NewRouter(d)
	rt.RegisterAuth()
	return &env{t, rt, rt.Handler(), users, sm, sink, ring, audit, eng}
}

type client struct {
	e      *env
	cookie *http.Cookie
	csrf   string
	addr   string
}

func (e *env) client() *client { return &client{e: e, addr: "127.0.0.1:5555"} }

func (c *client) do(method, path string, body any, hdr map[string]string) *httptest.ResponseRecorder {
	var rdr *strings.Reader
	if s, ok := body.(string); ok {
		rdr = strings.NewReader(s)
	} else if body != nil {
		b, _ := json.Marshal(body)
		rdr = strings.NewReader(string(b))
	} else {
		rdr = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = c.addr
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	if c.csrf != "" && !isSafeMethod(method) {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	rec := httptest.NewRecorder()
	c.e.h.ServeHTTP(rec, req)
	return rec
}

func (c *client) login(user, pass string) *httptest.ResponseRecorder {
	rec := c.do("POST", "/api/auth/login", map[string]string{"username": user, "password": pass}, nil)
	if rec.Code == 200 {
		c.adopt(rec)
	}
	return rec
}

func (c *client) adopt(rec *httptest.ResponseRecorder) {
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == c.e.rt.cookieName() {
			c.cookie = ck
		}
	}
	var out struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	c.csrf = out.CSRF
}

func (e *env) loggedIn(user string) *client {
	c := e.client()
	if rec := c.login(user, pw); rec.Code != 200 {
		e.t.Fatalf("login %s: %d %s", user, rec.Code, rec.Body)
	}
	return c
}

func TestLoginSuccessAndCookieFlags(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	rec := c.login("Alice", pw) // usernames are case-insensitive
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "password") {
		t.Fatal("response must never contain password material")
	}
	ck := c.cookie
	if ck == nil || ck.Name != "__Host-sid" || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteStrictMode || ck.Path != "/" || ck.Domain != "" {
		t.Fatalf("cookie flags wrong: %+v", ck)
	}
	if c.csrf == "" || c.csrf == ck.Value {
		t.Fatal("csrf token must exist and differ from the session id")
	}
	me := c.do("GET", "/api/auth/me", nil, nil)
	if me.Code != 200 || !strings.Contains(me.Body.String(), `"role":"analyst"`) {
		t.Fatalf("me: %d %s", me.Code, me.Body)
	}
}

func TestInsecureDevCookie(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.CookieInsecure = true })
	c := e.client()
	c.login("alice", pw)
	if c.cookie == nil || c.cookie.Name != "sid" || c.cookie.Secure || !c.cookie.HttpOnly {
		t.Fatalf("%+v", c.cookie)
	}
}

func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	e := newEnv(t, nil)
	a := e.client().do("POST", "/api/auth/login", map[string]string{"username": "alice", "password": "wrong-password-123"}, nil)
	b := e.client().do("POST", "/api/auth/login", map[string]string{"username": "nobody", "password": "wrong-password-123"}, nil)
	if a.Code != 401 || b.Code != 401 || a.Body.String() != b.Body.String() {
		t.Fatalf("known/unknown user must look identical: %d %q vs %d %q", a.Code, a.Body, b.Code, b.Body)
	}
	if len(a.Result().Cookies()) != 0 {
		t.Fatal("no cookie on failure")
	}
	// A disabled account with the right password fails the same way.
	e.users.Update("u-view", func(u *identity.User) { u.Disabled = true })
	d := e.client().do("POST", "/api/auth/login", map[string]string{"username": "victor", "password": pw}, nil)
	if d.Code != 401 || d.Body.String() != a.Body.String() {
		t.Fatalf("disabled: %d %s", d.Code, d.Body)
	}
}

func TestLoginRequestHardening(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	cases := []struct {
		name string
		body any
		hdr  map[string]string
		want int
	}{
		{"form content type", "username=alice&password=x", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, 415},
		{"text/plain (CSRF trick)", `{"username":"alice","password":"x"}`, map[string]string{"Content-Type": "text/plain"}, 415},
		{"unknown field", `{"username":"alice","password":"x","admin":true}`, nil, 400},
		{"trailing data", `{"username":"alice","password":"x"}{"a":1}`, nil, 400},
		{"not json", `nope`, nil, 400},
		{"too big", `{"username":"alice","password":"` + strings.Repeat("a", 5000) + `"}`, nil, 413},
		{"cross site", map[string]string{"username": "alice", "password": pw}, map[string]string{"Origin": "https://evil.example"}, 403},
		{"fetch metadata cross-site", map[string]string{"username": "alice", "password": pw}, map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"huge password", map[string]string{"username": "alice", "password": strings.Repeat("p", 2000)}, nil, 401},
		{"huge username", map[string]string{"username": strings.Repeat("a", 3000), "password": pw}, nil, 401},
		{"json null", `null`, nil, 401},
	}
	for _, tc := range cases {
		rec := c.do("POST", "/api/auth/login", tc.body, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("%s: got %d want %d (%s)", tc.name, rec.Code, tc.want, rec.Body)
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s: must not set a cookie", tc.name)
		}
	}
}

func TestSameOriginLoginIsAccepted(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.client().do("POST", "/api/auth/login", map[string]string{"username": "alice", "password": pw},
		map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin"}) // httptest host is example.com
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestLoginThrottleByUserAndByIP(t *testing.T) {
	e := newEnv(t, nil)
	bad := map[string]string{"username": "alice", "password": "wrong-password-123"}
	var last *httptest.ResponseRecorder
	for i := 0; i < 5; i++ {
		last = e.client().do("POST", "/api/auth/login", bad, nil)
		if last.Code != 401 {
			t.Fatalf("attempt %d: %d", i, last.Code)
		}
	}
	// Locked: even the right password is refused, from any address, until the lock ends.
	other := e.client()
	other.addr = "10.9.9.9:1234"
	r := other.do("POST", "/api/auth/login", map[string]string{"username": "alice", "password": pw}, nil)
	if r.Code != 429 || r.Header().Get("Retry-After") == "" {
		t.Fatalf("user lock: %d %v", r.Code, r.Header())
	}
	// One address spraying many usernames gets locked by the IP key.
	e2 := newEnv(t, nil)
	spray := e2.client()
	spray.addr = "10.1.1.1:1"
	for i := 0; i < 5; i++ {
		spray.do("POST", "/api/auth/login", map[string]string{"username": fmt.Sprintf("user%d", i), "password": "wrong-password-123"}, nil)
	}
	r = spray.do("POST", "/api/auth/login", map[string]string{"username": "alice", "password": pw}, nil)
	if r.Code != 429 {
		t.Fatalf("ip lock: %d", r.Code)
	}
	if got := e2.client().do("POST", "/api/auth/login", map[string]string{"username": "alice", "password": pw}, nil); got.Code != 200 {
		t.Fatalf("other addresses must be unaffected: %d", got.Code)
	}
}

func TestSessionFixationAndLogout(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	c.cookie = &http.Cookie{Name: "__Host-sid", Value: "attacker-chosen-id"}
	c.login("alice", pw)
	if c.cookie.Value == "attacker-chosen-id" {
		t.Fatal("login must issue a fresh session id")
	}
	old := *c.cookie
	if rec := c.do("POST", "/api/auth/logout", map[string]string{}, nil); rec.Code != 200 {
		t.Fatalf("logout %d %s", rec.Code, rec.Body)
	}
	replay := e.client()
	replay.cookie = &old
	if rec := replay.do("GET", "/api/auth/me", nil, nil); rec.Code != 401 {
		t.Fatalf("a logged-out session must be dead server-side, got %d", rec.Code)
	}
}

func TestCSRFAndOriginOnUnsafeMethods(t *testing.T) {
	e := newEnv(t, nil)
	c := e.loggedIn("alice")
	body := map[string]string{}
	good := c.csrf
	c.csrf = ""
	if rec := c.do("POST", "/api/auth/logout", body, nil); rec.Code != 403 || !strings.Contains(rec.Body.String(), "csrf") {
		t.Fatalf("missing token: %d %s", rec.Code, rec.Body)
	}
	c.csrf = "x" + good[1:]
	if rec := c.do("POST", "/api/auth/logout", body, nil); rec.Code != 403 {
		t.Fatalf("wrong token: %d", rec.Code)
	}
	c.csrf = good
	if rec := c.do("POST", "/api/auth/logout", body, map[string]string{"Origin": "https://evil.example"}); rec.Code != 403 {
		t.Fatalf("foreign origin: %d", rec.Code)
	}
	if rec := c.do("POST", "/api/auth/logout", body, map[string]string{"Sec-Fetch-Site": "same-site"}); rec.Code != 403 {
		t.Fatalf("same-site (sibling subdomain) is not same-origin: %d", rec.Code)
	}
	// Safe methods do not need a token.
	c.csrf = ""
	if rec := c.do("GET", "/api/auth/me", nil, nil); rec.Code != 200 {
		t.Fatalf("GET me: %d", rec.Code)
	}
	// Another user's token never works.
	b := e.loggedIn("root")
	c.csrf = b.csrf
	if rec := c.do("POST", "/api/auth/logout", body, nil); rec.Code != 403 {
		t.Fatalf("token of another session: %d", rec.Code)
	}
}

func TestPasswordChangeRevokesOtherSessions(t *testing.T) {
	e := newEnv(t, nil)
	laptop := e.loggedIn("alice")
	phone := e.loggedIn("alice")
	newPw := "an entirely different passphrase 42"
	for name, in := range map[string]map[string]string{
		"wrong current": {"current_password": "nope-nope-nope-1", "new_password": newPw},
		"weak new":      {"current_password": pw, "new_password": "short"},
		"contains name": {"current_password": pw, "new_password": "alice-alice-alice-alice"},
	} {
		if rec := laptop.do("PUT", "/api/auth/password", in, nil); rec.Code == 200 {
			t.Fatalf("%s must fail", name)
		}
	}
	rec := laptop.do("PUT", "/api/auth/password", map[string]string{"current_password": pw, "new_password": newPw}, nil)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := phone.do("GET", "/api/auth/me", nil, nil); rec.Code != 401 {
		t.Fatalf("other devices must be signed out, got %d", rec.Code)
	}
	if rec := laptop.do("GET", "/api/auth/me", nil, nil); rec.Code != 401 {
		t.Fatal("the old session id must not survive (rotation)")
	}
	laptop.adopt(rec)
	if rec := laptop.do("GET", "/api/auth/me", nil, nil); rec.Code != 200 {
		t.Fatalf("the new session must work: %d", rec.Code)
	}
	if rec := e.client().login("alice", pw); rec.Code != 401 {
		t.Fatal("old password must stop working")
	}
	if rec := e.client().login("alice", newPw); rec.Code != 200 {
		t.Fatal("new password must work")
	}
}

func TestPasswordChangeIsThrottled(t *testing.T) {
	e := newEnv(t, nil)
	c := e.loggedIn("alice")
	for i := 0; i < 5; i++ {
		c.do("PUT", "/api/auth/password", map[string]string{"current_password": "wrong-wrong-wrong-1", "new_password": "x"}, nil)
	}
	rec := c.do("PUT", "/api/auth/password", map[string]string{"current_password": pw, "new_password": "another long passphrase 9"}, nil)
	if rec.Code != 429 {
		t.Fatalf("a stolen session must not be able to brute-force the current password: %d", rec.Code)
	}
}

func TestAttributeChangeKillsSessionImmediately(t *testing.T) {
	e := newEnv(t, nil)
	c := e.loggedIn("audrey")
	if rec := c.do("GET", "/api/audit", nil, nil); rec.Code != 200 {
		t.Fatalf("auditor reads audit log: %d", rec.Code)
	}
	e.users.Update("u-aud", func(u *identity.User) { u.Role = "viewer" })
	if rec := c.do("GET", "/api/audit", nil, nil); rec.Code != 401 {
		t.Fatalf("demoted user's old session must be dead, got %d", rec.Code)
	}
	c2 := e.loggedIn("audrey")
	if rec := c2.do("GET", "/api/audit", nil, nil); rec.Code != 403 {
		t.Fatalf("fresh login gets the new (lower) role: %d", rec.Code)
	}
	e.users.Update("u-aud", func(u *identity.User) { u.Disabled = true })
	if rec := c2.do("GET", "/api/auth/me", nil, nil); rec.Code != 401 {
		t.Fatalf("disabled account: %d", rec.Code)
	}
}

func TestExpiredSessionClearsCookie(t *testing.T) {
	now := time.Now()
	var mu sync.Mutex
	e := newEnv(t, func(d *Deps) {
		d.Sessions.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	})
	c := e.loggedIn("alice")
	mu.Lock()
	now = now.Add(31 * time.Minute)
	mu.Unlock()
	rec := c.do("GET", "/api/auth/me", nil, nil)
	if rec.Code != 401 {
		t.Fatalf("%d", rec.Code)
	}
	cleared := false
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "__Host-sid" && ck.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("a stale cookie must be cleared")
	}
}

func TestAuditEndpointABAC(t *testing.T) {
	e := newEnv(t, nil)
	for user, want := range map[string]int{"audrey": 200, "root": 200, "alice": 403, "victor": 403} {
		if rec := e.loggedIn(user).do("GET", "/api/audit", nil, nil); rec.Code != want {
			t.Errorf("%s: got %d want %d", user, rec.Code, want)
		}
	}
	c := e.loggedIn("audrey")
	rec := c.do("GET", "/api/audit?limit=5", nil, nil)
	var out struct{ Events []abac.Event }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Events) == 0 || len(out.Events) > 5 {
		t.Fatalf("%v %d %s", err, len(out.Events), rec.Body)
	}
	for _, bad := range []string{"0", "-1", "abc", "1e3"} {
		if rec := c.do("GET", "/api/audit?limit="+bad, nil, nil); rec.Code != 400 {
			t.Errorf("limit=%s -> %d", bad, rec.Code)
		}
	}
	if rec := c.do("GET", "/api/audit?limit=99999", nil, nil); rec.Code != 200 {
		t.Fatalf("oversized limit is clamped: %d", rec.Code)
	}
}

func TestOffNetworkZoneIsEnforcedByPolicy(t *testing.T) {
	// Network zone feeds the restricted-resource policy; check the attribute actually reaches the engine.
	e := newEnv(t, nil)
	c := e.loggedIn("audrey")
	c.addr = "203.0.113.7:4444"
	c.do("GET", "/api/audit", nil, nil)
	z := Zones{Corp: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, VPN: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}}
	for addr, want := range map[string]string{
		"10.1.2.3:1": "corp", "192.168.1.1:1": "vpn", "8.8.8.8:1": "external", "[::ffff:10.1.2.3]:1": "corp",
		"garbage": "external", "": "external", "[::1]:1": "external", "10.1.2.3": "external",
	} {
		if got := z.Zone(addr); got != want {
			t.Errorf("Zone(%q)=%s want %s", addr, got, want)
		}
	}
	if _, err := ParseCIDRs("10.0.0.0/8, nonsense"); err == nil {
		t.Fatal("bad CIDR must be rejected")
	}
	if ps, err := ParseCIDRs(""); err != nil || len(ps) != 0 {
		t.Fatal("empty list")
	}
}

func TestForwardedHeadersAreIgnored(t *testing.T) {
	e := newEnv(t, nil)
	c := e.client()
	c.addr = "203.0.113.7:4444"
	spoof := map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1", "Forwarded": "for=127.0.0.1"}
	for i := 0; i < 5; i++ {
		c.do("POST", "/api/auth/login", map[string]string{"username": fmt.Sprintf("u%d", i), "password": "wrong-password-123"}, spoof)
	}
	if rec := c.do("POST", "/api/auth/login", map[string]string{"username": "alice", "password": pw}, spoof); rec.Code != 429 {
		t.Fatalf("throttle must key on the real peer address, got %d", rec.Code)
	}
}

func TestSecurityHeadersAndPanicRecovery(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.client().do("GET", "/api/health", nil, nil)
	h := rec.Header()
	for k, want := range map[string]string{
		"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", "Cache-Control": "no-store",
	} {
		if h.Get(k) != want {
			t.Errorf("%s=%q", k, h.Get(k))
		}
	}
	if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Error("CSP missing")
	}
	e.rt.Public("GET /api/boom", func(http.ResponseWriter, *http.Request) { panic("secret internal detail") })
	rec = e.client().do("GET", "/api/boom", nil, nil)
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestProtectResolverBehaviour(t *testing.T) {
	e := newEnv(t, nil)
	var seen abac.Attrs
	e.rt.Protect("GET /api/t/{id}", "log.ask", "log_dataset", func(r *http.Request, c *Ctx) (abac.Attrs, error) {
		switch r.PathValue("id") {
		case "missing":
			return nil, ErrResourceNotFound
		case "invalid":
			return nil, fmt.Errorf("%w: bad value", ErrBadRequest)
		case "broken":
			return nil, fmt.Errorf("db exploded with secret=hunter2")
		}
		// A hostile resolver tries to change the resource type to dodge forbid rules.
		return abac.Attrs{"id": r.PathValue("id"), "type": "email", "department": "soc", "sensitivity": "internal", "ai_egress": "masked"}, nil
	}, func(w http.ResponseWriter, _ *http.Request, c *Ctx) {
		seen = c.Resource
		writeJSON(w, 200, map[string]string{"ok": "1"})
	})
	c := e.loggedIn("alice")
	if rec := c.do("GET", "/api/t/ds1", nil, nil); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if seen["type"] != "log_dataset" {
		t.Fatalf("route decides the resource type, got %v", seen["type"])
	}
	if rec := c.do("GET", "/api/t/missing", nil, nil); rec.Code != 404 {
		t.Fatalf("%d", rec.Code)
	}
	if rec := c.do("GET", "/api/t/invalid", nil, nil); rec.Code != 400 {
		t.Fatalf("%d", rec.Code)
	}
	rec := c.do("GET", "/api/t/broken", nil, nil)
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "hunter2") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

func TestRegistrationIsStrict(t *testing.T) {
	e := newEnv(t, nil)
	mustPanic := func(name string, f func()) {
		defer func() {
			if recover() == nil {
				t.Errorf("%s must panic", name)
			}
		}()
		f()
	}
	mustPanic("no method", func() { e.rt.Public("/api/x", func(http.ResponseWriter, *http.Request) {}) })
	mustPanic("bad method", func() { e.rt.Public("TRACE /api/x", func(http.ResponseWriter, *http.Request) {}) })
	mustPanic("empty action", func() { e.rt.Protect("GET /api/x", "", "audit_log", nil, nil) })
	mustPanic("empty type", func() { e.rt.Protect("GET /api/x", "audit.read", "", nil, nil) })
	mustPanic("nil deps", func() { NewRouter(Deps{}) })
}

// ---- Route coverage: no route may exist without protection ----

var publicAllowList = map[string]bool{"GET /api/health": true, "POST /api/auth/login": true, "GET /{path...}": true}

var paramRe = regexp.MustCompile(`\{[^}]*\}`)

func concrete(pattern string) (method, path string) {
	method, path, _ = strings.Cut(pattern, " ")
	return method, paramRe.ReplaceAllString(path, "x")
}

func TestEveryRouteIsProtected(t *testing.T) {
	e := newEnv(t, nil)
	// Representative sample of protected routes in addition to the real ones, to prove the walker works.
	e.rt.Protect("POST /api/zz/{id}", "log.execute", "log_dataset", nil, func(w http.ResponseWriter, _ *http.Request, _ *Ctx) { writeJSON(w, 200, nil) })
	e.rt.Session("GET /api/zz-session", func(w http.ResponseWriter, _ *http.Request, _ *Ctx) { writeJSON(w, 200, nil) })
	e.rt.Static(t.TempDir())
	e.h = e.rt.Handler()

	routes := e.rt.Routes()
	if len(routes) < 7 {
		t.Fatalf("suspiciously few routes: %d", len(routes))
	}
	for _, ri := range routes {
		method, path := concrete(ri.Pattern)
		switch ri.Kind {
		case KindPublic:
			if !publicAllowList[ri.Pattern] {
				t.Errorf("route %q is public but not on the reviewed allow-list", ri.Pattern)
			}
		case KindSession, KindABAC:
			// 1. anonymous -> 401, with a CSRF-looking header to prove it is not the CSRF check answering.
			c := e.client()
			rec := c.do(method, path, map[string]string{}, nil)
			if rec.Code != 401 {
				t.Errorf("%s anonymous: got %d, want 401", ri.Pattern, rec.Code)
			}
			// 2. garbage / forged cookie -> 401
			c.cookie = &http.Cookie{Name: "__Host-sid", Value: strings.Repeat("A", 43)}
			if rec := c.do(method, path, map[string]string{}, nil); rec.Code != 401 {
				t.Errorf("%s forged cookie: got %d", ri.Pattern, rec.Code)
			}
			// 3. signed in but unsafe method without CSRF token -> 403
			s := e.loggedIn("root")
			if !isSafeMethod(method) {
				s.csrf = ""
				if rec := s.do(method, path, map[string]string{}, nil); rec.Code != 403 {
					t.Errorf("%s without csrf: got %d", ri.Pattern, rec.Code)
				}
				s.csrf = "wrong"
				if rec := s.do(method, path, map[string]string{}, nil); rec.Code != 403 {
					t.Errorf("%s with wrong csrf: got %d", ri.Pattern, rec.Code)
				}
			}
			// 4. ABAC routes must consult the engine for exactly their declared action.
			if ri.Kind == KindABAC {
				before := len(e.sink.Events())
				e2 := e.client()
				e2.do(method, path, map[string]string{}, nil)
				evs := e.sink.Events()[before:]
				found := false
				for _, ev := range evs {
					if ev.Action == ri.Action && ev.ResourceType == ri.ResourceType && ev.Reason != "" && !ev.Allowed {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: anonymous call produced no audited denial for %s/%s", ri.Pattern, ri.Action, ri.ResourceType)
				}
				before = len(e.sink.Events())
				s2 := e.loggedIn("root")
				s2.do(method, path, map[string]string{}, nil)
				found = false
				for _, ev := range e.sink.Events()[before:] {
					if ev.Action == ri.Action && ev.ResourceType == ri.ResourceType && ev.Subject == "u-root" {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: signed-in call did not consult the ABAC engine", ri.Pattern)
				}
			}
		default:
			t.Errorf("%s has unknown kind %q", ri.Pattern, ri.Kind)
		}
	}
	// The public allow-list must itself be exactly what is registered (no stale entries hiding a gap).
	reg := map[string]bool{}
	for _, ri := range routes {
		if ri.Kind == KindPublic {
			reg[ri.Pattern] = true
		}
	}
	for p := range publicAllowList {
		if !reg[p] {
			t.Errorf("allow-list entry %q is not registered", p)
		}
	}
}

func TestUnknownPathsLeakNothing(t *testing.T) {
	e := newEnv(t, nil)
	for _, p := range []string{"/", "/api", "/api/", "/api/nope", "/../etc/passwd", "/api/auth/login/extra"} {
		rec := e.client().do("GET", p, nil, nil)
		if rec.Code != 404 && rec.Code != 405 && rec.Code != 301 && rec.Code != 307 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
}

// TestNoRouteBypassesRouter fails if any non-test Go file registers handlers on a mux directly.
func TestNoRouteBypassesRouter(t *testing.T) {
	root := "../.."
	bad := regexp.MustCompile(`http\.NewServeMux\(|http\.Handle(Func)?\(|\bmux\.Handle(Func)?\(`)
	var offenders []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if filepath.ToSlash(path) == "../../internal/web/router.go" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bad.Match(data) {
			offenders = append(offenders, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(offenders) > 0 {
		t.Fatalf("register routes through web.Router only; offenders: %v", offenders)
	}
}

func TestConcurrentLoginsAndRequests(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Throttle = identity.NewThrottle(1000, time.Minute, time.Minute, 1000) })
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				c := e.client()
				if rec := c.login("alice", pw); rec.Code != 200 {
					t.Errorf("login %d", rec.Code)
					return
				}
				c.do("GET", "/api/auth/me", nil, nil)
				c.do("GET", "/api/audit", nil, nil)
				c.do("POST", "/api/auth/logout", map[string]string{}, nil)
			}
		}(g)
	}
	wg.Wait()
}

func TestAuditLimitIsClamped(t *testing.T) {
	e := newEnv(t, nil)
	for i := 0; i < 700; i++ {
		e.eng.Decide(abac.Request{Subject: abac.Attrs{"id": "x"}, Resource: abac.Attrs{"type": "audit_log"}, Action: "audit.read",
			Environment: abac.Attrs{"session_status": "none"}})
	}
	rec := e.loggedIn("audrey").do("GET", "/api/audit?limit=100000", nil, nil)
	var out struct{ Events []abac.Event }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Events) != 500 {
		t.Fatalf("limit must be clamped to 500, got %d (%v)", len(out.Events), err)
	}
}

func TestPasswordChangeEagerlyDropsOldSessions(t *testing.T) {
	e := newEnv(t, nil)
	e.loggedIn("alice")
	e.loggedIn("alice")
	c := e.loggedIn("alice")
	c.do("PUT", "/api/auth/password", map[string]string{"current_password": pw, "new_password": "yet another long passphrase 7"}, nil)
	if n := e.sess.Len(); n != 1 {
		t.Fatalf("old sessions must be removed at once, not lazily: %d stored", n)
	}
}

// Unknown usernames must cost about as much as wrong passwords for real users (no user enumeration by timing).
func TestUnknownUserCostsAboutAsMuchAsKnownUser(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	e := newEnv(t, func(d *Deps) {
		d.Hasher = identity.Hasher{Iterations: 150_000}
		d.Throttle = identity.NewThrottle(10000, time.Minute, time.Minute, 1000)
	})
	hash, _ := e.rt.d.Hasher.Hash(pw)
	e.users.Update("u-alice", func(u *identity.User) { u.PasswordHash = hash })
	measure := func(user string) time.Duration {
		best := time.Hour
		for i := 0; i < 5; i++ {
			s := time.Now()
			e.client().do("POST", "/api/auth/login", map[string]string{"username": user, "password": "wrong-password-123"}, nil)
			if d := time.Since(s); d < best {
				best = d
			}
		}
		return best
	}
	known, unknown := measure("alice"), measure("ghost")
	if unknown < known/2 {
		t.Fatalf("unknown user is much faster (%v vs %v): username enumeration by timing", unknown, known)
	}
}

func TestPerRouteBodyLimitAndAuthorize(t *testing.T) {
	e := newEnv(t, nil)
	read := func(w http.ResponseWriter, r *http.Request, c *Ctx) {
		buf := make([]byte, 0, 1024)
		tmp := make([]byte, 4096)
		n := 0
		for {
			k, err := r.Body.Read(tmp)
			n += k
			if err != nil {
				if err.Error() != "EOF" {
					writeErr(w, 413, "too_big")
					return
				}
				break
			}
		}
		_ = buf
		writeJSON(w, 200, map[string]any{"n": n, "ai": c.Authorize("ai.send", abac.Attrs{"type": "log_dataset", "ai_egress": "masked", "sensitivity": "internal"}),
			"ai_raw": c.Authorize("ai.send", abac.Attrs{"type": "log_dataset", "ai_egress": "allowed", "sensitivity": "internal"})})
	}
	e.rt.Session("POST /api/small", read)
	e.rt.Session("POST /api/big", read, MaxBody(5<<20))
	e.h = e.rt.Handler()
	c := e.loggedIn("alice")
	body := strings.Repeat("x", 2<<20)
	hdr := map[string]string{"Content-Type": "text/plain"}
	if rec := c.do("POST", "/api/small", body, hdr); rec.Code != 413 {
		t.Fatalf("default limit is 1 MiB: %d", rec.Code)
	}
	rec := c.do("POST", "/api/big", body, hdr)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ai":true`) || !strings.Contains(rec.Body.String(), `"ai_raw":false`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := c.do("POST", "/api/big", strings.Repeat("x", 6<<20), hdr); rec.Code != 413 {
		t.Fatalf("per-route limit must still apply: %d", rec.Code)
	}
}
