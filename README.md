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

Phases 0–7 are done: design, ABAC engine, users/login/sessions/protected routing, LogSentinel behind ABAC, phishing-detector behind ABAC, phishing_v2 batches behind ABAC, the unified Arabic RTL frontend, and the cross-module security test suite (`backend/internal/securitytest`). See the roadmap in `docs/architecture.md`.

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

## Email module at a glance

`POST /api/email/analyze` (`backend/internal/email`): local link checks always run; the AI model sees the email only when ABAC permits `ai.send` (user consent required). Without that, the answer is `suspicious` (local risk found) or `inconclusive` and never "safe".

## Email batch module at a glance

`POST /api/email/batches` (`backend/internal/emailbatch`): upload up to 20 `.eml` files (multipart field `files`, optional `?sensitivity=` and `?ai_egress=allowed|none`), then stream live results as SSE from `GET /api/email/batches/{id}/events` or read them from `GET /api/email/batches/{id}/results`. A batch is bound to its owner — another user holding the id is denied, an admin may view results but not stream. Email content reaches a provider only when ABAC permits `ai.send` (consent required); otherwise heuristics only and a clean file is `inconclusive`, never safe.

## Frontend at a glance

`frontend/` (React 18 + TypeScript, no CSS framework, CSP self-only): Arabic RTL shell with login/session restore, log investigation (upload, ask, inspectable/editable plan re-run without AI, exact raw lines, quota), single-email analysis (inconclusive is never shown as safe; `ai_note` explained), batch `.eml` analysis with live SSE results, and an audit page for auditor/admin. The session cookie is HttpOnly; the CSRF token is kept in memory only and sent as `X-CSRF-Token` on mutations. The Go server serves `frontend/dist` itself (`-static` flag, default `../frontend/dist` when run from `backend/`); unknown non-API paths fall back to `index.html`, and `/api/` is never served from disk.

## Known limits

Email AI use is rate-limited per user, not charged to the shared logs quota; the email module keeps its own provider clients beside the logs providers (same env keys); datasets and batches live in memory in a single instance; sensitivity labels are chosen by the uploader up to their clearance; no SSO/passkeys, policy-editing UI, or database yet.
