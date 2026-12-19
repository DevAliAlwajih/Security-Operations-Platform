# Security Operations Platform

A single application that combines three earlier projects behind one access-control layer:

- **LogSentinel**: investigate large server/auth logs with plain-English questions; no log data is ever sent to an AI provider.
- **phishing-detector**: analyse one email.
- **phishing_v2**: analyse batches of `.eml` files with live results.

Access to every function and every resource is decided by **ABAC** (attribute-based access control): who the user is, what the resource is, what is being done, and the circumstances. The default is deny.

## Layout

```
backend/    Go (standard library only)   cmd/server, internal/abac, ...
frontend/   React 18 + TypeScript + Vite + Vitest
docs/       architecture.md, abac-model.md, integration-map.md
```

## Commands

```
make check     # gofmt + go vet + go test -race + frontend tests (must pass on every commit)
make run       # build the frontend and start the server on 127.0.0.1:8080
```

Requires Go 1.24+ and Node 20+.

### Create a user and run

```
cd backend
SP_PASSWORD='a long passphrase' go run ./cmd/useradd -users data/users.json -username alice -role admin -department it -clearance restricted
go run ./cmd/server -users data/users.json -cookie-insecure   # -cookie-insecure only for plain-HTTP development
```

There are no default credentials: the server starts with zero users. Passwords are never accepted as flags.

## Status

Phases 0 (design), 1 (ABAC engine), 2 (users, login, sessions, protected routing) and 3 (LogSentinel behind ABAC) are done; Phase 4 (port phishing-detector) is next. The frontend for the log module arrives in Phase 6. See the roadmap in `docs/architecture.md`.

## Documents

- [Architecture](docs/architecture.md)
- [ABAC model](docs/abac-model.md) (Arabic and English)
- [Integration map](docs/integration-map.md)

## ABAC engine at a glance

`backend/internal/abac` (standard library only): policies are JSON, validated on load and swapped atomically; default deny, forbid overrides permit, fail closed on evaluation errors; audit events carry ids only; an AuthZEN 1.0 shaped adapter. Tests: 33 scenarios from the three projects, operator and parser tables, concurrency under `-race`, two fuzz targets, and mutation checks of each safety property. A decision takes under a microsecond on a laptop (`go test -bench Decide ./internal/abac`).


## Identity and routing at a glance

`internal/identity` (PBKDF2-HMAC-SHA256 600k, atomic 0600 user file, login throttle), `internal/session` (server-side, hashed ids, idle 30 min / absolute 8 h, revocation), `internal/web` (every route is registered through `Router` as `Public`, `Session` or `Protect(action, resource type)`). Cookie `__Host-sid`: HttpOnly, Secure, SameSite=Strict; CSRF header token plus Origin / Fetch-Metadata check on unsafe methods. A test fails if a route is registered outside the router or lacks protection.

## Log module at a glance

`backend/internal/logs`: upload a log file, ask in plain English, edit the plan and re-run without AI, view exact raw lines. Only a masked question can ever reach an AI provider; a second ABAC decision (`ai.send`) gates even that, and falls back to the offline translator. AI keys go in `backend/.env` (git-ignored; template: `backend/.env.example`). Generate a 50,000-row test file: `cd backend; go run ./cmd/gen -n 50000 -out data/sample.log`.
