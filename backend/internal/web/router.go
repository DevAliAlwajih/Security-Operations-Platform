// Package web is the HTTP layer. Every route is registered through Router, which is the only place that touches
// the standard mux: a route is either Public (an explicit allow-list), Session (any signed-in user) or
// Protect (signed in AND allowed by the ABAC engine for a named action on a named resource type).
package web

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"securityplatform/internal/abac"
	"securityplatform/internal/identity"
	"securityplatform/internal/session"
)

// Kind says how a route is protected.
type Kind string

const (
	KindPublic  Kind = "public"
	KindSession Kind = "session"
	KindABAC    Kind = "abac"
)

// RouteInfo describes a registered route (used by the route-coverage test and docs).
type RouteInfo struct {
	Pattern      string
	Kind         Kind
	Action       string
	ResourceType string
}

// Ctx is what a protected handler receives: the verified user and session.
type Ctx struct {
	User    identity.User
	Session session.Session
	// Resource holds the attributes the resolver returned (metadata only).
	Resource abac.Attrs

	subject abac.Attrs
	env     abac.Attrs
	eng     *abac.Engine
}

// Authorize asks the ABAC engine a further question for the same caller and environment (for example ai.send
// after log.ask). The decision is audited like every other one. res must carry a string "type".
func (c *Ctx) Authorize(action string, res abac.Attrs) bool {
	return c.eng.Decide(abac.Request{Subject: c.subject, Resource: res, Environment: c.env, Action: action}).Allowed
}

// Option tunes one route.
type Option func(*routeOpts)

type routeOpts struct{ maxBody int64 }

// DefaultMaxBody is the request body limit of a route that does not choose its own.
const DefaultMaxBody = 1 << 20

// MaxBody sets the request body limit of one route (for example a large file upload).
func MaxBody(n int64) Option { return func(o *routeOpts) { o.maxBody = n } }

func buildOpts(opts []Option) routeOpts {
	o := routeOpts{maxBody: DefaultMaxBody}
	for _, f := range opts {
		f(&o)
	}
	return o
}

func limitBody(max int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, max)
		next.ServeHTTP(w, r)
	})
}

// Handler is a protected handler.
type Handler func(w http.ResponseWriter, r *http.Request, c *Ctx)

// Resolver loads the metadata attributes of the resource a request targets. It must never load content.
// Return ErrResourceNotFound for a missing resource.
type Resolver func(r *http.Request, c *Ctx) (abac.Attrs, error)

// ErrResourceNotFound makes Protect answer 404.
var ErrResourceNotFound = errors.New("resource not found")

// ErrBadRequest makes Protect answer 400 (a resolver found the request itself invalid).
var ErrBadRequest = errors.New("bad request")

// Deps are the collaborators of the router.
type Deps struct {
	Users          identity.UserStore
	Sessions       *session.Manager
	Engine         *abac.Engine
	Audit          abac.Sink // optional: receives authentication events
	Hasher         identity.Hasher
	Throttle       *identity.Throttle
	Zones          Zones
	CookieInsecure bool // development only: drop the Secure flag and the __Host- prefix
	Recent         func(n int) []abac.Event
}

// Router registers routes and builds the final handler.
type Router struct {
	d         Deps
	mux       *http.ServeMux
	routes    []RouteInfo
	dummyHash string
}

var patternRe = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE) /[^ ]*$`)

// NewRouter builds a router. It panics on missing mandatory dependencies (programmer error).
func NewRouter(d Deps) *Router {
	if d.Users == nil || d.Sessions == nil || d.Engine == nil || d.Throttle == nil {
		panic("web: missing dependency")
	}
	dummy, err := d.Hasher.Hash("dummy-password-for-timing-equalisation")
	if err != nil {
		panic(err)
	}
	return &Router{d: d, mux: http.NewServeMux(), dummyHash: dummy}
}

// Routes lists every registered route.
func (rt *Router) Routes() []RouteInfo { return append([]RouteInfo(nil), rt.routes...) }

func (rt *Router) add(info RouteInfo, h http.Handler) {
	if !patternRe.MatchString(info.Pattern) {
		panic("web: route pattern must be \"METHOD /path\": " + info.Pattern)
	}
	rt.routes = append(rt.routes, info)
	rt.mux.Handle(info.Pattern, h)
}

// Public registers an unauthenticated route. Keep this list tiny: a test pins it.
func (rt *Router) Public(pattern string, h http.HandlerFunc, opts ...Option) {
	o := buildOpts(opts)
	rt.add(RouteInfo{Pattern: pattern, Kind: KindPublic}, limitBody(o.maxBody, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isSafeMethod(r.Method) && !sameOrigin(r) {
			writeErr(w, http.StatusForbidden, "cross_site")
			return
		}
		h(w, r)
	})))
}

// Static serves the built frontend (Phase 6) from dir as public files: the
// login page must load before any session exists, so this is on the reviewed
// public allow-list. It never serves /api/ paths, directory listings, or
// anything outside dir; unknown non-API paths fall back to index.html (SPA).
func (rt *Router) Static(dir string) {
	root, err := filepath.Abs(dir)
	if err != nil {
		panic("web: bad static dir: " + err.Error())
	}
	rt.Public("GET /{path...}", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			writeErr(w, http.StatusNotFound, "not_found")
			return
		}
		clean := path.Clean("/" + r.URL.Path)
		full := filepath.Join(root, filepath.FromSlash(clean))
		if full != root && !strings.HasPrefix(full, root+string(filepath.Separator)) {
			writeErr(w, http.StatusNotFound, "not_found")
			return
		}
		if st, err := os.Stat(full); err == nil && st.Mode().IsRegular() {
			serveFile(w, r, full, st)
			return
		}
		if path.Ext(clean) != "" {
			writeErr(w, http.StatusNotFound, "not_found")
			return
		}
		index := filepath.Join(root, "index.html")
		st, err := os.Stat(index)
		if err != nil || !st.Mode().IsRegular() {
			writeErr(w, http.StatusNotFound, "not_found")
			return
		}
		serveFile(w, r, index, st)
	})
}

func serveFile(w http.ResponseWriter, r *http.Request, name string, st os.FileInfo) {
	f, err := os.Open(name)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found")
		return
	}
	defer f.Close()
	if strings.HasSuffix(name, "index.html") {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeContent(w, r, filepath.Base(name), st.ModTime(), f)
}

// Session registers a route open to any signed-in user.
func (rt *Router) Session(pattern string, h Handler, opts ...Option) {
	o := buildOpts(opts)
	rt.add(RouteInfo{Pattern: pattern, Kind: KindSession}, limitBody(o.maxBody, rt.guard("", "", nil, h)))
}

// Protect registers a route that additionally requires the ABAC engine to permit action on resourceType.
func (rt *Router) Protect(pattern, action, resourceType string, res Resolver, h Handler, opts ...Option) {
	o := buildOpts(opts)
	if action == "" || resourceType == "" {
		panic("web: Protect needs an action and a resource type")
	}
	rt.add(RouteInfo{Pattern: pattern, Kind: KindABAC, Action: action, ResourceType: resourceType},
		limitBody(o.maxBody, rt.guard(action, resourceType, res, h)))
}

// Handler returns the full handler with the common middleware.
func (rt *Router) Handler() http.Handler {
	return recoverer(securityHeaders(rt.mux))
}

func (rt *Router) cookieName() string {
	if rt.d.CookieInsecure {
		return "sid"
	}
	return "__Host-sid"
}

func (rt *Router) setCookie(w http.ResponseWriter, id string, exp time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: rt.cookieName(), Value: id, Path: "/", Expires: exp, HttpOnly: true,
		Secure: !rt.d.CookieInsecure, SameSite: http.SameSiteStrictMode,
	})
}

func (rt *Router) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: rt.cookieName(), Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(0, 0), HttpOnly: true,
		Secure: !rt.d.CookieInsecure, SameSite: http.SameSiteStrictMode,
	})
}

// authenticate resolves the cookie to a verified user. why is "none", "expired" or "revoked" on failure.
func (rt *Router) authenticate(r *http.Request) (c *Ctx, why string) {
	ck, err := r.Cookie(rt.cookieName())
	if err != nil || ck.Value == "" {
		return nil, "none"
	}
	s, st := rt.d.Sessions.Validate(ck.Value)
	if st != session.StatusActive {
		return nil, "expired"
	}
	u, ok := rt.d.Users.ByID(s.UserID)
	if !ok || u.Disabled || u.AttrVersion != s.AttrVersion {
		// The account changed (role, clearance, password, disabled...) or vanished: the session dies now.
		rt.d.Sessions.Revoke(ck.Value)
		return nil, "revoked"
	}
	return &Ctx{User: u, Session: s}, ""
}

func (rt *Router) subjectAttrs(u identity.User) abac.Attrs {
	return abac.Attrs{"id": u.ID, "role": u.Role, "department": u.Department, "clearance": u.Clearance, "ai_consent": u.AIConsent}
}

func (rt *Router) guard(action, resourceType string, res Resolver, h Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unsafe := !isSafeMethod(r.Method)
		if unsafe && !sameOrigin(r) {
			writeErr(w, http.StatusForbidden, "cross_site")
			return
		}
		zone := rt.d.Zones.Zone(r.RemoteAddr)
		c, why := rt.authenticate(r)
		if c == nil {
			if action != "" { // an anonymous attempt on a protected action is still an audited decision
				rt.d.Engine.Decide(abac.Request{
					Subject: abac.Attrs{}, Resource: abac.Attrs{"type": resourceType}, Action: action,
					Environment: abac.Attrs{"session_status": why, "network_zone": zone},
				})
			}
			if _, err := r.Cookie(rt.cookieName()); err == nil {
				rt.clearCookie(w)
			}
			writeErr(w, http.StatusUnauthorized, "unauthenticated")
			return
		}
		c.subject = rt.subjectAttrs(c.User)
		c.env = abac.Attrs{"session_status": "active", "network_zone": zone}
		c.eng = rt.d.Engine
		if unsafe {
			got := r.Header.Get("X-CSRF-Token")
			if subtle.ConstantTimeCompare([]byte(got), []byte(c.Session.CSRF)) != 1 {
				writeErr(w, http.StatusForbidden, "csrf")
				return
			}
		}
		if action != "" {
			attrs := abac.Attrs{}
			if res != nil {
				got, err := res(r, c)
				switch {
				case errors.Is(err, ErrResourceNotFound):
					writeErr(w, http.StatusNotFound, "not_found")
					return
				case errors.Is(err, ErrBadRequest):
					writeErr(w, http.StatusBadRequest, "bad_request")
					return
				case err != nil:
					writeErr(w, http.StatusInternalServerError, "internal")
					return
				}
				for k, v := range got {
					attrs[k] = v
				}
			}
			attrs["type"] = resourceType // the route decides the type; a resolver cannot widen it
			c.Resource = attrs
			if !c.Authorize(action, attrs) {
				writeErr(w, http.StatusForbidden, "forbidden")
				return
			}
		}
		h(w, r, c)
	})
}
