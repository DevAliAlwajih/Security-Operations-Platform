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

## Status

Phases 0 (design) and 1 (ABAC engine) are done; Phase 2 (users, login, sessions) is next. See the roadmap in `docs/architecture.md`.

## Documents

- [Architecture](docs/architecture.md)
- [ABAC model](docs/abac-model.md) (Arabic and English)
- [Integration map](docs/integration-map.md)

## ABAC engine at a glance

`backend/internal/abac` (standard library only): policies are JSON, validated on load and swapped atomically; default deny, forbid overrides permit, fail closed on evaluation errors; audit events carry ids only; an AuthZEN 1.0 shaped adapter. Tests: 33 scenarios from the three projects, operator and parser tables, concurrency under `-race`, two fuzz targets, and mutation checks of each safety property. A decision takes under a microsecond on a laptop (`go test -bench Decide ./internal/abac`).
