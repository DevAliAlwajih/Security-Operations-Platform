# Architecture

## 1. Shape

One Go binary (a modular monolith) serving one React app. Modules are packages with narrow interfaces; there are no network hops between them, which keeps latency low and the attack surface small.

```
 Browser (React 18 + TypeScript)
        |  HTTPS, session cookie
        v
 +--------------------------- Go server (stdlib only) --------------------------+
 |  middleware: recover, security headers, body limits, request id               |
 |  authn: session -> subject attributes                                         |
 |  PEP: Protect(action, resolveResource)  --->  PDP: abac.Engine.Decide         |
 |                                         <---  permit / deny (+ audit event)   |
 |  +-----------+  +----------------+  +--------------+  +-----------------+    |
 |  | logs      |  | email (single) |  | emailbatch   |  | admin / audit   |    |
 |  | (LogSent.)|  | (phish-detect) |  | (phishing_v2)|  | users, policies |    |
 |  +-----------+  +----------------+  +--------------+  +-----------------+    |
 |        shared: ai providers, quota, audit sink                                |
 +--------------------------------------------------------------------------------+
```

## 2. Request flow

1. Middleware limits the body and headers.
2. The session cookie resolves to a user and its subject attributes; an invalid session yields environment `session_status` other than `active`.
3. The route handler is wrapped by `Protect(action, resolver)`. The resolver loads **only metadata** of the resource (type, id, owner, department, sensitivity, `ai_egress`), never content.
4. `Engine.Decide` returns permit or deny. Deny returns `403` with a generic body; the reason goes to the audit log only.
5. Before any call to an AI provider the module asks for `ai.send` on the same resource. A denial means the module continues with local analysis.
6. Every decision is written to the audit sink (time, subject id, action, resource type and id, decision, policy ids). Content and attribute values are never logged.

## 3. Identity and storage (Phase 2)

- Users, departments, roles and clearances come from a store behind an interface; the first implementation is a JSON file written atomically (temp file, then rename). A database can replace it later without changing callers.
- Passwords: PBKDF2-SHA256 from the standard library (`crypto/pbkdf2`, Go 1.24), with per-user salt and a high iteration count.
- Sessions: random 256-bit opaque ids stored **server side**, sent in a cookie that is `HttpOnly`, `Secure`, `SameSite=Strict`; the id is rotated at login, sessions expire, can be revoked, and are invalidated when a user's attributes change. State-changing requests require an Origin check plus a CSRF token.
- Content (emails, log lines) stays in memory only and is dropped with the session or by LRU, as in the original projects. Only ownership metadata persists.

## 4. Decisions and why

| Decision | Reason |
|---|---|
| Go stdlib only | same as LogSentinel and phishing-detector; no supply-chain exposure; PBKDF2 and HMAC are available in the standard library |
| Own small ABAC engine with an AuthZEN-shaped interface | a fixed operator set is easy to test and to reason about; the interface lets OPA or Cedar replace it later if needed. Cedar and OPA were considered; neither is needed for these requirements, and both add a dependency |
| Server-side sessions rather than JWT | instant revocation, nothing sensitive in the browser, simplest for a first-party web app |
| Modular monolith | fastest and simplest to secure for three modules and one team |
| Ports, not rewrites | keeps the already tested detection and investigation engines intact |

## 4.1 What is deliberately out of scope for now

Single sign-on, passkeys, a policy editing UI, multi-instance deployment, and a database. Each has a seam in the design (user store interface, authenticator interface, policy loader, in-memory stores) so they can be added without redesign.

## 5. Roadmap

| Phase | Content | Status |
|---|---|---|
| 0 | repository skeleton, design documents | done |
| 1 | ABAC engine with tests built on resources from all three projects | done |
| 2 | users, login, sessions, protection middleware and route-coverage test | done |
| 3 | port LogSentinel behind ABAC (backend; UI in phase 6) | done |
| 4 | port phishing-detector (backend; UI in phase 6) | done |
| 5 | port phishing_v2 behind ABAC (backend; UI in phase 6) | done |
| 6 | unified frontend (Arabic RTL, served by the Go binary from frontend/dist) | done |
| 7 | security test suite (authorization matrix, ownership isolation, concurrency) | |

## 6. Questions for the supervisor

1. Is a unified application with login expected, or ABAC applied to each project separately? (This plan assumes the former.)
2. Should the platform keep the stdlib-only rule, or are vetted libraries acceptable?
3. Which attributes and departments exist in the real setting (roles, clearance levels)?
