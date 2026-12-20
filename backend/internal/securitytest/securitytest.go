// Package securitytest is the Phase 7 cross-module security suite: it wires
// the whole platform (auth, logs, email, emailbatch) exactly as the server
// does, with the real default policies, and attacks it the way an outsider
// or a lower-privileged insider would — IDOR across modules, CSRF/origin on
// module routes, prompt/SQL/script injection through log and email content,
// quota and upload limits under concurrency, and hostile oversized input.
//
// The package contains tests only; this file exists so the package has a
// documented home and `go vet ./...` sees it even without -run.
package securitytest
