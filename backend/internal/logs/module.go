package logs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	"securityplatform/internal/abac"
	"securityplatform/internal/logs/ai"
	"securityplatform/internal/logs/engine"
	"securityplatform/internal/logs/ingest"
	"securityplatform/internal/logs/plan"
	"securityplatform/internal/logs/quota"
	"securityplatform/internal/web"
)

// Limits on what the API accepts and returns.
const (
	MaxJSONBody      = 128 << 10
	MaxRowsPerCall   = 200
	MaxGroupsOut     = 1000
	MaxLinesPerGroup = 1000
	MaxRowLinesOut   = 5000
)

var sensitivities = map[string]bool{"public": true, "internal": true, "confidential": true, "restricted": true}
var nameRe = regexp.MustCompile(`^[\p{L}\p{N} ._-]{1,64}$`)

// Module serves /api/logs/*.
type Module struct {
	Store       *Store
	Translator  *ai.Translator // may call external providers; used only when ABAC permits ai.send
	Offline     *ai.Translator // rule-based only (no providers); used when ai.send is denied
	Quota       *quota.Manager
	MaxUpload   int64
	AskTimeout  time.Duration
	ExecTimeout time.Duration
	Ingest      ingest.Options
	loadSem     chan struct{}
}

func (m *Module) init() {
	if m.MaxUpload <= 0 {
		m.MaxUpload = 256 << 20
	}
	if m.AskTimeout <= 0 {
		m.AskTimeout = 8 * time.Second
	}
	if m.ExecTimeout <= 0 {
		m.ExecTimeout = 5 * time.Second
	}
	if m.Offline == nil {
		m.Offline = &ai.Translator{Quota: m.Quota}
	}
	m.loadSem = make(chan struct{}, 2)
}

func metaAttrs(id string, mt Meta) abac.Attrs {
	// ai_egress is always "masked" for log datasets: only the sanitized question may reach a provider.
	return abac.Attrs{"id": id, "owner": mt.Owner, "department": mt.Department, "sensitivity": mt.Sensitivity, "ai_egress": "masked"}
}

// resolveDataset loads metadata only (never content) for authorization.
func (m *Module) resolveDataset(r *http.Request, _ *web.Ctx) (abac.Attrs, error) {
	id := r.PathValue("id")
	mt, ok := m.Store.MetaOf(id)
	if !ok {
		return nil, web.ErrResourceNotFound
	}
	return metaAttrs(id, mt), nil
}

// Register adds the module's routes.
func (m *Module) Register(rt *web.Router) {
	m.init()
	rt.Protect("POST /api/logs", "log.upload", "log_dataset", func(r *http.Request, c *web.Ctx) (abac.Attrs, error) {
		sens := r.URL.Query().Get("sensitivity")
		if sens == "" {
			sens = "internal"
		}
		if !sensitivities[sens] {
			return nil, fmt.Errorf("%w: unknown sensitivity", web.ErrBadRequest)
		}
		// The resource is the dataset about to be created: it belongs to the uploader's department.
		return metaAttrs("new", Meta{Owner: c.User.ID, Department: c.User.Department, Sensitivity: sens}), nil
	}, m.handleLoad, web.MaxBody(m.MaxUpload))
	rt.Session("GET /api/logs", func(w http.ResponseWriter, _ *http.Request, c *web.Ctx) {
		web.WriteJSON(w, 200, map[string]any{"datasets": m.Store.ListByOwner(c.User.ID)})
	})
	rt.Session("GET /api/logs/quota", m.handleQuota)
	rt.Protect("POST /api/logs/{id}/ask", "log.ask", "log_dataset", m.resolveDataset, m.handleAsk, web.MaxBody(MaxJSONBody))
	rt.Protect("POST /api/logs/{id}/execute", "log.execute", "log_dataset", m.resolveDataset, m.handleExecute, web.MaxBody(MaxJSONBody))
	rt.Protect("POST /api/logs/{id}/rows", "log.view_raw", "log_dataset", m.resolveDataset, m.handleRows, web.MaxBody(MaxJSONBody))
}

// ---- load ----

type loadResp struct {
	DatasetID    string         `json:"dataset_id"`
	Lines        int            `json:"lines"`
	Records      int            `json:"records"`
	Malformed    int            `json:"malformed"`
	Blank        int            `json:"blank"`
	ByReason     map[string]int `json:"malformed_by_reason"`
	Truncated    bool           `json:"truncated"`
	TruncatedWhy string         `json:"truncated_why,omitempty"`
	Sensitivity  string         `json:"sensitivity"`
	Department   string         `json:"department"`
}

func (m *Module) handleLoad(w http.ResponseWriter, r *http.Request, c *web.Ctx) {
	select {
	case m.loadSem <- struct{}{}:
		defer func() { <-m.loadSem }()
	default:
		web.WriteErr(w, http.StatusTooManyRequests, "too_many_uploads")
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			web.WriteErr(w, http.StatusRequestEntityTooLarge, "file_too_large")
		} else {
			web.WriteErr(w, http.StatusBadRequest, "could_not_read_upload")
		}
		return
	}
	if len(raw) == 0 {
		web.WriteErr(w, http.StatusBadRequest, "empty_file")
		return
	}
	name := r.URL.Query().Get("name")
	if name != "" && !nameRe.MatchString(name) {
		web.WriteErr(w, http.StatusBadRequest, "bad_name")
		return
	}
	res, err := ingest.Parse(bytes.NewReader(raw), m.Ingest)
	if err != nil {
		web.WriteErr(w, http.StatusBadRequest, "could_not_parse_file")
		return
	}
	// Stored metadata is exactly what ABAC authorized: the resolver is the single source of truth.
	mt := Meta{Owner: fmt.Sprint(c.Resource["owner"]), Department: fmt.Sprint(c.Resource["department"]),
		Sensitivity: fmt.Sprint(c.Resource["sensitivity"]), Name: name}
	d := m.Store.Add(raw, res, mt)
	web.WriteJSON(w, 200, loadResp{DatasetID: d.ID, Lines: res.Lines, Records: len(res.Records), Malformed: res.MalformedN,
		Blank: res.Blank, ByReason: res.ByReason, Truncated: res.Truncated, TruncatedWhy: res.TruncatedWhy,
		Sensitivity: mt.Sensitivity, Department: mt.Department})
}

// ---- results ----

type GroupDTO struct {
	Key        string `json:"key"`
	Count      int    `json:"count"`
	Lines      []int  `json:"lines"`
	LinesTotal int    `json:"lines_total"`
	Detail     string `json:"detail,omitempty"`
}

type ResultDTO struct {
	Kind       string             `json:"kind"`
	Total      int                `json:"total"`
	Lines      []int              `json:"lines,omitempty"`
	LinesTotal int                `json:"lines_total"`
	Groups     []GroupDTO         `json:"groups,omitempty"`
	Trace      []engine.StepTrace `json:"trace"`
	Truncated  bool               `json:"truncated"`
	ElapsedMs  float64            `json:"elapsed_ms"`
}

func toDTO(res *engine.Result, elapsed time.Duration) *ResultDTO {
	d := &ResultDTO{Kind: res.Kind, Total: res.Total, Trace: res.Trace, ElapsedMs: float64(elapsed.Microseconds()) / 1000}
	if res.Kind == "rows" {
		d.LinesTotal = len(res.Lines)
		d.Lines = res.Lines
		if len(d.Lines) > MaxRowLinesOut {
			d.Lines, d.Truncated = d.Lines[:MaxRowLinesOut], true
		}
		return d
	}
	d.Groups = []GroupDTO{}
	for i, g := range res.Groups {
		if i >= MaxGroupsOut {
			d.Truncated = true
			break
		}
		lines := g.Lines
		if len(lines) > MaxLinesPerGroup {
			lines, d.Truncated = lines[:MaxLinesPerGroup], true
		}
		d.Groups = append(d.Groups, GroupDTO{Key: g.Key, Count: g.Count, Lines: lines, LinesTotal: len(g.Lines), Detail: g.Detail})
	}
	return d
}

func (m *Module) dataset(w http.ResponseWriter, r *http.Request) (*Dataset, bool) {
	d, ok := m.Store.Get(r.PathValue("id"))
	if !ok { // evicted between authorization and use
		web.WriteErr(w, http.StatusNotFound, "not_found")
	}
	return d, ok
}

func (m *Module) run(ctx context.Context, d *Dataset, p *plan.Plan) (*ResultDTO, error) {
	t0 := time.Now()
	res, err := engine.Run(ctx, d.Parse.Records, p)
	if err != nil {
		return nil, err
	}
	return toDTO(res, time.Since(t0)), nil
}

// ---- ask ----

type askResp struct {
	Plan      *plan.Plan `json:"plan"`
	Source    string     `json:"source"`
	Degraded  bool       `json:"degraded"`
	AIAllowed bool       `json:"ai_allowed"`
	Sanitized string     `json:"sanitized"`
	Notes     []string   `json:"notes"`
	Result    *ResultDTO `json:"result"`
	ElapsedMs int64      `json:"elapsed_ms"`
}

func (m *Module) handleAsk(w http.ResponseWriter, r *http.Request, c *web.Ctx) {
	var req struct {
		Question string `json:"question"`
	}
	if !web.DecodeJSON(w, r, MaxJSONBody, &req) {
		return
	}
	d, ok := m.dataset(w, r)
	if !ok {
		return
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), m.AskTimeout) // strict total response cap
	defer cancel()
	// A second, audited decision: may a (masked) question from this user about this dataset leave the process?
	aiAllowed := c.Authorize("ai.send", c.Resource)
	tr := m.Offline
	if aiAllowed && m.Translator != nil {
		tr = m.Translator
	}
	out, err := tr.Translate(ctx, c.User.ID, req.Question) // quota is keyed by the authenticated user, not the address
	if err != nil {
		code, msg := http.StatusUnprocessableEntity, err.Error()
		switch {
		case errors.Is(err, ai.ErrBadQuestion):
			code = http.StatusBadRequest
		case errors.Is(err, context.DeadlineExceeded):
			code, msg = http.StatusGatewayTimeout, "timed out"
		}
		resp := map[string]any{"error": msg}
		if out != nil {
			resp["notes"], resp["sanitized"] = out.Notes, out.Sanitized
		}
		web.WriteJSON(w, code, resp)
		return
	}
	result, err := m.run(ctx, d, out.Plan)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			web.WriteErr(w, http.StatusGatewayTimeout, "timed_out_executing_plan")
		} else {
			web.WriteJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		}
		return
	}
	web.WriteJSON(w, 200, askResp{Plan: out.Plan, Source: out.Source, Degraded: out.Degraded, AIAllowed: aiAllowed,
		Sanitized: out.Sanitized, Notes: out.Notes, Result: result, ElapsedMs: time.Since(start).Milliseconds()})
}

// ---- execute (no AI) ----

func (m *Module) handleExecute(w http.ResponseWriter, r *http.Request, _ *web.Ctx) {
	var req struct {
		Plan json.RawMessage `json:"plan"`
	}
	if !web.DecodeJSON(w, r, MaxJSONBody, &req) {
		return
	}
	d, ok := m.dataset(w, r)
	if !ok {
		return
	}
	p, err := plan.Decode(bytes.NewReader(req.Plan))
	if err != nil {
		web.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), m.ExecTimeout)
	defer cancel()
	result, err := m.run(ctx, d, p)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			web.WriteErr(w, http.StatusGatewayTimeout, "timed_out_executing_plan")
		} else {
			web.WriteJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		}
		return
	}
	web.WriteJSON(w, 200, map[string]any{"plan": p, "result": result})
}

// ---- raw rows ----

// RowDTO is one raw log line. Text is data: the UI must render it as plain text.
type RowDTO struct {
	Line      int    `json:"line"`
	Raw       string `json:"raw"`
	Truncated bool   `json:"truncated,omitempty"`
}

func (m *Module) handleRows(w http.ResponseWriter, r *http.Request, _ *web.Ctx) {
	var req struct {
		Lines []int `json:"lines"`
	}
	if !web.DecodeJSON(w, r, MaxJSONBody, &req) {
		return
	}
	if len(req.Lines) == 0 || len(req.Lines) > MaxRowsPerCall {
		web.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("lines must contain 1-%d line numbers", MaxRowsPerCall)})
		return
	}
	d, ok := m.dataset(w, r)
	if !ok {
		return
	}
	rows := make([]RowDTO, 0, len(req.Lines))
	for _, n := range req.Lines {
		raw, trunc, found := d.RawLine(n)
		if !found {
			web.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("line %d does not exist", n)})
			return
		}
		rows = append(rows, RowDTO{Line: n, Raw: raw, Truncated: trunc})
	}
	web.WriteJSON(w, 200, map[string]any{"rows": rows})
}

// ---- quota ----

func (m *Module) handleQuota(w http.ResponseWriter, _ *http.Request, c *web.Ctx) {
	g, u, l := m.Quota.Stats(), m.Quota.UserStats(c.User.ID), m.Quota.Limits()
	web.WriteJSON(w, 200, map[string]any{
		"global": map[string]int64{"calls": g.Calls, "tokens": g.Tokens, "max_calls": l.MaxCalls, "max_tokens": l.MaxTokens},
		"you":    map[string]int64{"calls": u.Calls, "tokens": u.Tokens, "max_calls": l.UserCalls, "max_tokens": l.UserTokens},
	})
}
