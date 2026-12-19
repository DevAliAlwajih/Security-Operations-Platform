# Integration map

How the three existing projects map into the platform. Facts below were read from the repositories `DevAliAlwajih/phishing-detector` (`891c342`), `DevAliAlwajih/phishing_v2` (`4df517c`) and the local LogSentinel (final).

## 1. What exists

| | LogSentinel | phishing-detector | phishing_v2 |
|---|---|---|---|
| Purpose | investigate large log files with plain-English questions | analyse **one** email text | analyse up to **20 `.eml`** files, stream results |
| Go module | `logsentinel` (stdlib only) | `phishing-detector/backend` (stdlib only) | `phishing_v2` (one dependency: `godotenv`) |
| Routes | `POST /api/load`, `/api/ask`, `/api/execute`, `/api/rows`, `GET /api/quota`, `/api/health` | `POST /api/analyze` | `POST /api/batches`, `GET /api/batches/{id}/events` (SSE), `GET /api/health` |
| Frontend | React 18, Vite 5, Vitest 2 | React 19, Vite 6, Vitest 3 | React 18, Vite 7, Vitest 5 |
| AI providers | Groq, Gemini, OpenRouter | Groq, OpenRouter (+ mock) | OpenRouter, Groq (+ heuristic fallback) |
| What goes to AI | masked question only, never log data | email text | email content, optional |
| Rate limiting | shared atomic quota per user key | per-IP fixed window (5/min) | per-IP limiter |
| Storage | in-memory LRU of datasets | none by design | in-memory batches |
| Authentication | none | none | none |
| Verdict vocabulary | n/a | `phishing`, `suspicious`, `no_signs_found` | `phishing`, `suspicious`, `safe` + score |

## 2. Decisions

- **Go stdlib only** for the platform. It is the common denominator of the earlier projects; `godotenv` in phishing_v2 is replaced by a small `.env` loader (LogSentinel already has one).
- **React 18** for the unified frontend (two of three projects use it). Components ported from phishing-detector are checked against 18 when moved.
- **Engines are ported unchanged**, one package tree per module, module paths rewritten, original tests kept and passing. No algorithm is rewritten during the merge.
- **Verdict vocabulary:** the platform uses phishing-detector's `no_signs_found`, because its design note rejects "safe 100%" as a claim; phishing_v2's `safe` is mapped to it in the adapter.
- **Rate limits:** each module keeps its own limiter. In addition the platform applies one quota keyed by authenticated user id (LogSentinel's atomic quota, fed with the user id instead of the TCP peer address).

## 3. Route to ABAC mapping

| Route (platform path) | Action | Resource | Extra check |
|---|---|---|---|
| `POST /api/logs?sensitivity=&name=` (raw file body) | `log.upload` | `log_dataset` (new; owner and department from the uploader, `ai_egress = masked`) | uploader may choose sensitivity up to own clearance |
| `POST /api/logs/{id}/ask` | `log.ask`, then `ai.send` | `log_dataset` | if `ai.send` is denied: offline translator only (response says `ai_allowed: false`) |
| `POST /api/logs/{id}/execute` | `log.execute` | `log_dataset` | no AI call |
| `POST /api/logs/{id}/rows` | `log.view_raw` | `log_dataset` | |
| `GET /api/logs`, `GET /api/logs/quota` | session only | caller's own datasets / own quota | |
| `POST /api/email/analyze` | `email.analyze`, then `ai.send` | `email` | if `ai.send` is denied: heuristics only, response says so |
| `POST /api/email/batches` | `emailbatch.submit` | `email_batch` (owner = caller, `file_count`) | |
| `GET /api/email/batches/{id}/events` | `emailbatch.stream` | `email_batch` | owner or admin; fixes unauthenticated access by batch id |
| `GET /api/email/batches/{id}/results` | `emailbatch.view_results` | `email_batch` | |
| `/api/admin/users`, `/api/admin/policies` | `admin.manage_users`, `admin.manage_policies` | `user`, `policy` | admin on `corp`/`vpn` |
| `GET /api/audit` | `audit.read` | `audit_log` | |
| `GET /api/health`, `POST /api/auth/login`, static files | none | | explicit public allowlist; a test fails on any other unprotected route |

## 4. Hazards found while reading the code

- phishing_v2 streams batch events by batch id with no caller identity; anyone holding the id could read the results. The platform binds each batch to its owner.
- The two phishing projects send email text to an external provider by design; LogSentinel must not. The `ai_egress` attribute and the `ai.send` action make this an enforced policy instead of a per-module habit.
- All three use the TCP peer address as identity; behind a proxy that would collapse users into one. The platform keys limits by authenticated user.

## 5. Phase 3 notes (LogSentinel in the platform)

- Packages `ai`, `engine`, `ingest`, `plan`, `quota`, `gen` live under `backend/internal/logs/` and are byte-identical to LogSentinel except for import paths (a commit with exactly that change exists); their original tests pass unchanged.
- The old API surface (`/api/load`, `/api/ask`, ... with `dataset_id` in the body) became resource-oriented routes (`/api/logs/{id}/...`) so that the router can load the dataset's metadata and ask ABAC **before** the body is read.
- `log.view_results` is defined in the policies (auditors) but no route uses it yet: LogSentinel returns results inside `ask`/`execute` and stores none. Decide with the supervisor whether auditors need a results view; it would need stored results.
- The quota is keyed by user id instead of the TCP peer address.
