package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"securityplatform/internal/abac"
	"securityplatform/internal/identity"
)

const (
	maxUsernameLen = 64
	maxLoginPwLen  = 1024
	loginBodyLimit = 4 << 10
)

type userView struct {
	ID         string `json:"id"`
	Username   string `json:"username"`
	Role       string `json:"role"`
	Department string `json:"department"`
	Clearance  string `json:"clearance"`
	AIConsent  bool   `json:"ai_consent"`
}

func view(u identity.User) userView {
	return userView{u.ID, u.Username, u.Role, u.Department, u.Clearance, u.AIConsent}
}

// RegisterAuth adds health, login, logout, me, password change and audit routes.
func (rt *Router) RegisterAuth() {
	rt.Public("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	rt.Public("POST /api/auth/login", rt.login)
	rt.Session("POST /api/auth/logout", func(w http.ResponseWriter, r *http.Request, c *Ctx) {
		if ck, err := r.Cookie(rt.cookieName()); err == nil {
			rt.d.Sessions.Revoke(ck.Value)
		}
		rt.clearCookie(w)
		rt.authEvent(c.User.ID, "auth.logout", true, "logout")
		writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
	})
	rt.Session("GET /api/auth/me", func(w http.ResponseWriter, _ *http.Request, c *Ctx) {
		writeJSON(w, http.StatusOK, map[string]any{
			"user": view(c.User), "csrf_token": c.Session.CSRF, "expires": c.Session.Expires.UTC().Format(time.RFC3339),
		})
	})
	rt.Session("PUT /api/auth/password", rt.changePassword)
	rt.Protect("GET /api/audit", "audit.read", "audit_log", nil, func(w http.ResponseWriter, r *http.Request, _ *Ctx) {
		n := 100
		if s := r.URL.Query().Get("limit"); s != "" {
			v, err := strconv.Atoi(s)
			if err != nil || v < 1 {
				writeErr(w, http.StatusBadRequest, "bad_limit")
				return
			}
			n = min(v, 500)
		}
		var evs []abac.Event
		if rt.d.Recent != nil {
			evs = rt.d.Recent(n)
		}
		if evs == nil {
			evs = []abac.Event{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": evs})
	})
}

func (rt *Router) authEvent(subject, action string, ok bool, reason string) {
	if rt.d.Audit == nil {
		return
	}
	defer func() { _ = recover() }()
	rt.d.Audit.Record(abac.Event{
		Time: time.Now(), Subject: subject, Action: action, ResourceType: "session", Allowed: ok, Reason: reason,
	})
}

func (rt *Router) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, loginBodyLimit, &in) {
		return
	}
	uname := strings.ToLower(in.Username)
	if len(uname) > maxUsernameLen {
		uname = uname[:maxUsernameLen]
	}
	ukey, ikey := "u:"+uname, "ip:"+clientIP(r.RemoteAddr)
	for _, k := range []string{ukey, ikey} {
		if ok, wait := rt.d.Throttle.Allow(k); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			writeErr(w, http.StatusTooManyRequests, "too_many_attempts")
			return
		}
	}
	fail := func(subject string) {
		rt.d.Throttle.Fail(ukey)
		rt.d.Throttle.Fail(ikey)
		rt.authEvent(subject, "auth.login", false, "invalid_credentials")
		writeErr(w, http.StatusUnauthorized, "invalid_credentials")
	}
	u, found := rt.d.Users.ByUsername(in.Username)
	hash := rt.dummyHash
	if found {
		hash = u.PasswordHash
	}
	// Always do one full verification so unknown and known users take the same time.
	okPw := false
	if len(in.Password) <= maxLoginPwLen {
		okPw, _ = rt.d.Hasher.Verify(in.Password, hash)
	}
	if !found || !okPw || u.Disabled {
		subject := ""
		if found {
			subject = u.ID
		}
		fail(subject)
		return
	}
	if rt.d.Hasher.NeedsRehash(u.PasswordHash) {
		if nh, err := rt.d.Hasher.Hash(in.Password); err == nil {
			if nu, err := rt.d.Users.Update(u.ID, func(x *identity.User) { x.PasswordHash = nh }); err == nil {
				u = nu
			}
		}
	}
	rt.d.Throttle.Reset(ukey)
	id, s, err := rt.d.Sessions.Create(u.ID, u.AttrVersion) // always a fresh id: no session fixation
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal")
		return
	}
	rt.setCookie(w, id, s.Expires)
	rt.authEvent(u.ID, "auth.login", true, "login")
	writeJSON(w, http.StatusOK, map[string]any{
		"user": view(u), "csrf_token": s.CSRF, "expires": s.Expires.UTC().Format(time.RFC3339),
	})
}

func (rt *Router) changePassword(w http.ResponseWriter, r *http.Request, c *Ctx) {
	var in struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !decodeJSON(w, r, loginBodyLimit, &in) {
		return
	}
	key := "pw:" + c.User.ID
	if ok, wait := rt.d.Throttle.Allow(key); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "too_many_attempts")
		return
	}
	okPw := false
	if len(in.Current) <= maxLoginPwLen {
		okPw, _ = rt.d.Hasher.Verify(in.Current, c.User.PasswordHash)
	}
	if !okPw {
		rt.d.Throttle.Fail(key)
		rt.authEvent(c.User.ID, "auth.password_change", false, "invalid_credentials")
		writeErr(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	if err := identity.ValidatePassword(in.New, c.User.Username); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "weak_password")
		return
	}
	nh, err := rt.d.Hasher.Hash(in.New)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal")
		return
	}
	nu, err := rt.d.Users.Update(c.User.ID, func(x *identity.User) { x.PasswordHash = nh })
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal")
		return
	}
	rt.d.Throttle.Reset(key)
	rt.d.Sessions.RevokeUser(nu.ID) // every other device is signed out
	id, s, err := rt.d.Sessions.Create(nu.ID, nu.AttrVersion)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal")
		return
	}
	rt.setCookie(w, id, s.Expires)
	rt.authEvent(nu.ID, "auth.password_change", true, "password_changed")
	writeJSON(w, http.StatusOK, map[string]any{
		"user": view(nu), "csrf_token": s.CSRF, "expires": s.Expires.UTC().Format(time.RFC3339),
	})
}
