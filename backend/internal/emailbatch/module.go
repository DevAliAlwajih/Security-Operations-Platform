// Package emailbatch is the batch .eml analysis module (phishing_v2 ported
// behind ABAC). A batch is bound to its authenticated owner: streaming or
// viewing results by batch id alone — the original IDOR hole — is denied by
// policy. Email content reaches an AI provider only when the ABAC engine
// permits ai.send for this user and batch; otherwise only local heuristics
// run and a clean file is "inconclusive", never "no_signs_found".
package emailbatch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"securityplatform/internal/abac"
	emailanalysis "securityplatform/internal/email/analysis"
	"securityplatform/internal/emailbatch/analysis"
	"securityplatform/internal/emailbatch/emlparse"
	"securityplatform/internal/emailbatch/model"
	"securityplatform/internal/emailbatch/pipeline"
	"securityplatform/internal/web"
)

// MaxFiles is the batch size cap; policy deny-batch-over-limit enforces the
// same number in ABAC, the handler enforces it before any processing.
const MaxFiles = 20

var sensitivities = map[string]bool{"public": true, "internal": true, "confidential": true, "restricted": true}

// Module serves /api/email/batches*.
type Module struct {
	AI            emailanalysis.Analyzer // Phase 4 model chain; nil: local heuristics only
	Logger        *slog.Logger           // metadata only, never email content
	Store         *Store                 // nil: in-memory, 64 batches, 15m TTL
	RatePerMinute int                    // submissions per user (default 10, as in phishing_v2)
	MaxConcurrent int                    // concurrently running batches (default 4)
	Workers       int                    // pipeline workers per batch (default 4)
	FileTimeout   time.Duration          // per file (default 30s)
	AIBudget      time.Duration          // per file AI budget, < FileTimeout (default 15s)
	BatchTimeout  time.Duration          // whole batch (default 5m)
	Limits        emlparse.Limits        // zero: emlparse.DefaultLimits

	limiter  *limiter
	inflight chan struct{}
}

func (m *Module) init() {
	if m.RatePerMinute < 1 {
		m.RatePerMinute = 10
	}
	if m.MaxConcurrent < 1 {
		m.MaxConcurrent = 4
	}
	if m.Workers < 1 {
		m.Workers = 4
	}
	if m.FileTimeout <= 0 {
		m.FileTimeout = 30 * time.Second
	}
	if m.AIBudget <= 0 || m.AIBudget >= m.FileTimeout {
		m.AIBudget = m.FileTimeout / 2
	}
	if m.BatchTimeout <= 0 {
		m.BatchTimeout = 5 * time.Minute
	}
	if m.Limits.MaxBytes == 0 {
		m.Limits = emlparse.DefaultLimits
	}
	if m.Store == nil {
		m.Store = NewStore(64, 15*time.Minute)
	}
	if m.Logger == nil {
		m.Logger = slog.New(slog.DiscardHandler)
	}
	m.limiter = newLimiter(m.RatePerMinute, time.Minute)
	m.inflight = make(chan struct{}, m.MaxConcurrent)
}

// Register adds the module's routes. Every route is ABAC-protected.
func (m *Module) Register(rt *web.Router) {
	m.init()
	total := int64(MaxFiles)*int64(m.Limits.MaxBytes) + 1<<20 // files + multipart overhead
	rt.Protect("POST /api/email/batches", "emailbatch.submit", "email_batch", m.submitAttrs, m.submit, web.MaxBody(total))
	rt.Protect("GET /api/email/batches/{id}/events", "emailbatch.stream", "email_batch", m.resolveBatch, m.stream)
	rt.Protect("GET /api/email/batches/{id}/results", "emailbatch.view_results", "email_batch", m.resolveBatch, m.results)
}

func batchAttrs(id string, mt Meta) abac.Attrs {
	return abac.Attrs{"type": "email_batch", "id": id, "owner_id": mt.OwnerID, "department": mt.Department,
		"sensitivity": mt.Sensitivity, "ai_egress": mt.AIEgress, "file_count": mt.FileCount}
}

// submitAttrs: the batch about to be created belongs to the caller. Like log
// uploads, sensitivity/ai_egress arrive as query parameters so the resolver
// can authorize before the multipart body is read; file_count is re-checked
// in the handler once the parts are counted.
func (m *Module) submitAttrs(r *http.Request, c *web.Ctx) (abac.Attrs, error) {
	sens := r.URL.Query().Get("sensitivity")
	if sens == "" {
		sens = "internal"
	}
	if !sensitivities[sens] {
		return nil, fmt.Errorf("%w: unknown sensitivity", web.ErrBadRequest)
	}
	egress := r.URL.Query().Get("ai_egress")
	if egress == "" {
		egress = "allowed"
	}
	if egress != "allowed" && egress != "none" {
		return nil, fmt.Errorf("%w: unknown ai_egress", web.ErrBadRequest)
	}
	return batchAttrs("new", Meta{OwnerID: c.User.ID, Department: c.User.Department, Sensitivity: sens, AIEgress: egress}), nil
}

// resolveBatch loads metadata only (never results) for authorization.
func (m *Module) resolveBatch(r *http.Request, _ *web.Ctx) (abac.Attrs, error) {
	id := r.PathValue("id")
	mt, ok := m.Store.MetaOf(id)
	if !ok {
		return nil, web.ErrResourceNotFound
	}
	return batchAttrs(id, mt), nil
}

type submitResponse struct {
	BatchID    string `json:"batch_id"`
	Total      int    `json:"total"`
	EventsURL  string `json:"events_url"`
	ResultsURL string `json:"results_url"`
	AIUsed     bool   `json:"ai_used"`
	AINote     string `json:"ai_note,omitempty"` // ai_not_permitted | ai_not_configured | ai_disabled_by_request
}

func (m *Module) submit(w http.ResponseWriter, r *http.Request, c *web.Ctx) {
	start := time.Now()
	status, count := http.StatusAccepted, 0
	defer func() { // metadata only
		m.Logger.Info("emailbatch.submit", "user", c.User.ID, "status", status, "files", count, "duration_ms", time.Since(start).Milliseconds())
	}()
	fail := func(code int, msg string) { status = code; web.WriteErr(w, code, msg) }

	if !m.limiter.allow(c.User.ID) { // per authenticated user, not per address
		w.Header().Set("Retry-After", "60")
		fail(http.StatusTooManyRequests, "too_many_requests")
		return
	}
	files, total, err := readFiles(r, m.Limits.MaxBytes)
	count = total
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			fail(http.StatusRequestEntityTooLarge, "upload_too_large")
		} else {
			fail(http.StatusBadRequest, "bad_upload")
		}
		return
	}
	meta := Meta{OwnerID: c.User.ID, Department: c.User.Department,
		Sensitivity: c.Resource["sensitivity"].(string), AIEgress: c.Resource["ai_egress"].(string), FileCount: total}
	// Second, audited submit decision with the real file_count: this is where
	// policy deny-batch-over-limit (>20) bites.
	if !c.Authorize("emailbatch.submit", batchAttrs("new", meta)) {
		if total > MaxFiles {
			fail(http.StatusBadRequest, "too_many_files")
		} else {
			fail(http.StatusForbidden, "forbidden")
		}
		return
	}
	if total == 0 {
		fail(http.StatusBadRequest, "no_files")
		return
	}
	select {
	case m.inflight <- struct{}{}:
	default:
		w.Header().Set("Retry-After", "5")
		fail(http.StatusTooManyRequests, "busy")
		return
	}

	// Second, audited ai.send decision before any email content may leave the
	// process. It is taken once, at submit time, for the whole batch.
	note := ""
	switch {
	case r.URL.Query().Get("use_ai") == "false":
		note = "ai_disabled_by_request"
	case m.AI == nil:
		note = "ai_not_configured"
	case !c.Authorize("ai.send", batchAttrs("new", meta)):
		note = "ai_not_permitted"
	}
	var ai model.Analyzer
	if note == "" {
		ai = analysis.AIAdapter{Model: m.AI}
	}
	pipe := pipeline.New(pipeline.Config{Workers: m.Workers, FileTimeout: m.FileTimeout, Limits: m.Limits},
		analysis.Combined{AI: ai, AIBudget: m.AIBudget})

	b := newBatch(newID(), meta, time.Now())
	m.Store.Add(b)
	b.Publish(model.Event{Type: "batch_queued", Total: total, At: time.Now()})
	go func() { // detached from the request: the POST returns immediately
		defer func() { <-m.inflight }()
		ctx, cancel := context.WithTimeout(context.Background(), m.BatchTimeout)
		defer cancel()
		pipe.Run(ctx, files, b.Publish)
	}()

	web.WriteJSON(w, http.StatusAccepted, submitResponse{
		BatchID: b.ID, Total: total,
		EventsURL:  "/api/email/batches/" + b.ID + "/events",
		ResultsURL: "/api/email/batches/" + b.ID + "/results",
		AIUsed:     note == "", AINote: note,
	})
}

// stream serves the SSE event log. Authorization already happened in the
// router guard (emailbatch.stream); this handler only replays and follows.
func (m *Module) stream(w http.ResponseWriter, r *http.Request, _ *web.Ctx) {
	b, ok := m.Store.Get(r.PathValue("id"))
	if !ok {
		web.WriteErr(w, http.StatusNotFound, "not_found")
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		web.WriteErr(w, http.StatusInternalServerError, "streaming_unsupported")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fl.Flush()

	next := 0
	if id, err := strconv.Atoi(r.Header.Get("Last-Event-ID")); err == nil && id >= 0 {
		next = id + 1 // resume after the last event the client saw
	}
	for {
		ev, ok := b.Next(r.Context(), next) // returns on client disconnect
		if !ok {
			return
		}
		data, _ := json.Marshal(ev)
		if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, data); err != nil {
			return
		}
		fl.Flush()
		next++
	}
}

type resultsResponse struct {
	BatchID string        `json:"batch_id"`
	Done    bool          `json:"done"`
	Total   int           `json:"total"`
	Events  []model.Event `json:"events"`
}

func (m *Module) results(w http.ResponseWriter, r *http.Request, _ *web.Ctx) {
	b, ok := m.Store.Get(r.PathValue("id"))
	if !ok {
		web.WriteErr(w, http.StatusNotFound, "not_found")
		return
	}
	events, done := b.Snapshot()
	web.WriteJSON(w, http.StatusOK, resultsResponse{BatchID: b.ID, Done: done, Total: b.Meta.FileCount, Events: events})
}

// readFiles streams the multipart body (no temp files). It counts every file
// part but only keeps the first MaxFiles+1, so an over-limit batch is
// detected (and audited) without buffering it all.
func readFiles(r *http.Request, perFile int) (files []pipeline.File, total int, err error) {
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" || params["boundary"] == "" {
		return nil, 0, errors.New("expected multipart/form-data")
	}
	mr := multipart.NewReader(r.Body, params["boundary"])
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			return files, total, nil
		}
		if err != nil {
			return nil, total, err
		}
		if p.FormName() != "files" || p.FileName() == "" {
			p.Close()
			continue
		}
		total++
		if total > MaxFiles {
			_, _ = io.Copy(io.Discard, io.LimitReader(p, int64(perFile)+1))
			p.Close()
			continue
		}
		// +1 so the parser can tell "exactly at limit" from "over limit".
		data, err := io.ReadAll(io.LimitReader(p, int64(perFile)+1))
		p.Close()
		if err != nil {
			return nil, total, err
		}
		files = append(files, pipeline.File{Name: safeName(p.FileName()), Data: data})
	}
}

func safeName(n string) string {
	n = filepath.Base(strings.ReplaceAll(n, "\\", "/"))
	n = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, n)
	if len(n) > 100 {
		n = n[:100]
	}
	if n == "" || n == "." {
		n = "unnamed.eml"
	}
	return strings.ToValidUTF8(n, "_")
}

func newID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// limiter is a fixed-window counter per key, cleared every window so it
// cannot grow (same shape as the single-email module's).
type limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	now    func() time.Time
	start  time.Time
	counts map[string]int
}

func newLimiter(limit int, window time.Duration) *limiter {
	return &limiter{limit: limit, window: window, now: time.Now, counts: map[string]int{}}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := l.now(); now.Sub(l.start) >= l.window {
		l.start = now
		clear(l.counts)
	}
	if l.counts[key] >= l.limit {
		return false
	}
	l.counts[key]++
	return true
}
