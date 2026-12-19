// Package email is the single-email phishing analysis module. The email text goes to an AI provider only when
// the ABAC engine permits ai.send for this user and this request; otherwise only local link checks run and the
// response says so ("inconclusive" is never presented as "safe").
package email

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"securityplatform/internal/abac"
	"securityplatform/internal/email/analysis"
	"securityplatform/internal/email/heuristics"
	"securityplatform/internal/web"
)

// Limits of the original phishing-detector, kept as defaults.
const (
	MaxBody       = 64 << 10
	MaxEmailBytes = 20 << 10
)

// Module serves /api/email/*.
type Module struct {
	AI            analysis.Analyzer // nil: no provider configured, local checks only
	Logger        *slog.Logger      // metadata only, never email content
	RatePerMinute int               // per user (default 5)
	MaxConcurrent int               // default 10
	Timeout       time.Duration     // default 15s

	limiter *limiter
	slots   chan struct{}
}

func (m *Module) init() {
	if m.RatePerMinute < 1 {
		m.RatePerMinute = 5
	}
	if m.MaxConcurrent < 1 {
		m.MaxConcurrent = 10
	}
	if m.Timeout <= 0 {
		m.Timeout = 15 * time.Second
	}
	if m.Logger == nil {
		m.Logger = slog.New(slog.DiscardHandler)
	}
	m.limiter = newLimiter(m.RatePerMinute, time.Minute)
	m.slots = make(chan struct{}, m.MaxConcurrent)
}

// Register adds the module's routes.
func (m *Module) Register(rt *web.Router) {
	m.init()
	rt.Protect("POST /api/email/analyze", "email.analyze", "email", func(_ *http.Request, c *web.Ctx) (abac.Attrs, error) {
		return emailAttrs(c), nil
	}, m.analyze, web.MaxBody(MaxBody))
}

// emailAttrs: an email being analysed belongs to the caller; sending it to a provider is "allowed" by the
// platform but still needs the subject's ai_consent (policy permit-ai-send-allowed-consent).
func emailAttrs(c *web.Ctx) abac.Attrs {
	return abac.Attrs{"type": "email", "id": "new", "owner": c.User.ID, "department": c.User.Department, "sensitivity": "internal", "ai_egress": "allowed"}
}

type request struct {
	Email    string `json:"email"`
	Language string `json:"language,omitempty"`
	UseAI    *bool  `json:"use_ai,omitempty"` // false: the caller forbids sending the text to any provider
}

type response struct {
	Verdict string   `json:"verdict"`
	Reasons []string `json:"reasons"`
	Advice  string   `json:"advice"`
	Partial bool     `json:"partial"`
	AIUsed  bool     `json:"ai_used"`
	AINote  string   `json:"ai_note,omitempty"` // ai_not_permitted | ai_not_configured | ai_disabled_by_request
}

func (m *Module) analyze(w http.ResponseWriter, r *http.Request, c *web.Ctx) {
	start := time.Now()
	status, size := http.StatusOK, 0
	defer func() { // metadata only
		m.Logger.Info("email.analyze", "user", c.User.ID, "status", status, "email_bytes", size, "duration_ms", time.Since(start).Milliseconds())
	}()
	fail := func(code int, msg string) { status = code; web.WriteErr(w, code, msg) }

	if !m.limiter.allow(c.User.ID) { // per authenticated user, not per address
		w.Header().Set("Retry-After", "60")
		fail(http.StatusTooManyRequests, "too_many_requests")
		return
	}
	var req request
	if !web.DecodeJSON(w, r, MaxBody, &req) {
		status = 400
		return
	}
	size = len(req.Email)
	if strings.TrimSpace(req.Email) == "" {
		fail(http.StatusBadRequest, "empty_email")
		return
	}
	if size > MaxEmailBytes {
		fail(http.StatusRequestEntityTooLarge, "email_too_large")
		return
	}
	lang := req.Language
	if lang == "" {
		lang = "en"
	}
	if lang != "en" && lang != "ar" {
		fail(http.StatusBadRequest, "unsupported_language")
		return
	}
	select {
	case m.slots <- struct{}{}:
		defer func() { <-m.slots }()
	default:
		fail(http.StatusServiceUnavailable, "busy_do_not_treat_as_safe")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), m.Timeout)
	defer cancel()

	note := ""
	switch {
	case req.UseAI != nil && !*req.UseAI:
		note = "ai_disabled_by_request"
	case m.AI == nil:
		note = "ai_not_configured"
	case !c.Authorize("ai.send", emailAttrs(c)): // second, audited decision: may this text leave the process?
		note = "ai_not_permitted"
	}

	if note != "" {
		m.localOnly(ctx, w, req.Email, lang, note, &status)
		return
	}
	result, partial, err := analysis.NewService(heuristics.Analyzer{}, m.AI).Analyze(ctx, req.Email, lang)
	if err != nil {
		m.Logger.Error("analysis failed", "user", c.User.ID, "error", err) // causes never contain email text
		fail(http.StatusServiceUnavailable, "analysis_failed_do_not_treat_as_safe")
		return
	}
	name, defAdvice, ok := describe(result.Verdict, lang)
	if !ok {
		fail(http.StatusServiceUnavailable, "analysis_failed_do_not_treat_as_safe")
		return
	}
	advice := result.Advice
	if strings.TrimSpace(advice) == "" {
		advice = defAdvice
	}
	web.WriteJSON(w, 200, response{Verdict: name, Reasons: append([]string{}, result.Reasons...), Advice: advice, Partial: partial, AIUsed: true})
}

// localOnly answers from the local link checks. Finding nothing is "inconclusive", never "no_signs_found".
func (m *Module) localOnly(ctx context.Context, w http.ResponseWriter, text, lang, note string, status *int) {
	res, err := heuristics.Analyzer{}.Analyze(ctx, text)
	if err != nil {
		*status = http.StatusServiceUnavailable
		web.WriteErr(w, *status, "analysis_failed_do_not_treat_as_safe")
		return
	}
	reasons := append([]string{}, res.Reasons...)
	if res.Verdict >= analysis.Suspicious {
		name, advice, _ := describe(res.Verdict, lang)
		web.WriteJSON(w, 200, response{Verdict: name, Reasons: reasons, Advice: advice, Partial: true, AINote: note})
		return
	}
	advice := "Only local link checks ran, so nothing can be said about this email. Do not treat it as safe."
	if lang == "ar" {
		advice = "أُجريت فحوص الروابط المحلية فقط، لذا لا يمكن الحكم على هذا البريد. لا تعتبره آمنًا."
	}
	web.WriteJSON(w, 200, response{Verdict: "inconclusive", Reasons: reasons, Advice: advice, Partial: true, AINote: note})
}

func describe(v analysis.Verdict, language string) (name, advice string, ok bool) {
	if language == "ar" {
		switch v {
		case analysis.Phishing:
			return "phishing", "لا تنقر على الروابط، ولا تفتح المرفقات، ولا ترد على الرسالة. أبلغ عن البريد.", true
		case analysis.Suspicious:
			return "suspicious", "لا تنقر على الروابط. تحقّق عبر الموقع الرسمي مباشرة.", true
		case analysis.NoSignsFound:
			return "no_signs_found", "لم تُكتشف علامات تصيد، لكن هذا لا يثبت أن البريد آمن.", true
		}
		return "", "", false
	}
	switch v {
	case analysis.Phishing:
		return "phishing", "Do not click links, open attachments or reply. Report the email.", true
	case analysis.Suspicious:
		return "suspicious", "Do not click links. Verify through the official website.", true
	case analysis.NoSignsFound:
		return "no_signs_found", "No signs were found, but this does not prove the email is safe.", true
	}
	return "", "", false
}

// limiter is a fixed-window counter per key (from phishing-detector), cleared every window so it cannot grow.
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

// Chain tries analyzers in order and returns the first success (provider failover). Every attempt except the
// last gets two thirds of the time that remains, so a hanging provider cannot starve the next one.
func Chain(as ...analysis.Analyzer) analysis.Analyzer {
	if len(as) == 1 {
		return as[0]
	}
	return chain(as)
}

type chain []analysis.Analyzer

func (c chain) Analyze(ctx context.Context, email string) (analysis.Result, error) {
	return c.AnalyzeWithLanguage(ctx, email, "en")
}

func (c chain) AnalyzeWithLanguage(ctx context.Context, email, lang string) (analysis.Result, error) {
	var errs []error
	for i, a := range c {
		actx, cancel := ctx, context.CancelFunc(func() {})
		if i < len(c)-1 {
			if dl, ok := ctx.Deadline(); ok {
				actx, cancel = context.WithTimeout(ctx, time.Until(dl)*2/3)
			}
		}
		var res analysis.Result
		var err error
		if la, ok := a.(analysis.LanguageAnalyzer); ok {
			res, err = la.AnalyzeWithLanguage(actx, email, lang)
		} else {
			res, err = a.Analyze(actx, email)
		}
		cancel()
		if err == nil {
			return res, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return analysis.Result{}, errors.Join(errs...)
}
