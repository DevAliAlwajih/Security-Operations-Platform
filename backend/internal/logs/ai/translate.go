package ai

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"securityplatform/internal/logs/plan"
	"securityplatform/internal/logs/quota"
)

// Outcome is the result of translating one question.
type Outcome struct {
	Plan      *plan.Plan    `json:"plan"`
	Source    string        `json:"source"`    // "ai:<provider>", "cache" or "offline"
	Degraded  bool          `json:"degraded"`  // true when the offline fallback produced the plan
	Sanitized string        `json:"sanitized"` // exactly what was (or would have been) sent to the AI
	Notes     []string      `json:"notes"`     // attempt log: failures, quota, repairs
	Elapsed   time.Duration `json:"elapsed_ns"`
}

// Translator turns questions into plans with strict time, quota and safety controls.
type Translator struct {
	Providers   []Provider
	Quota       *quota.Manager
	Total       time.Duration // hard cap for the whole call including fallback (default 8s)
	Margin      time.Duration // time kept free for local work after the AI phase (default 400ms)
	PerProvider time.Duration // cap per provider attempt (default 3.5s)
	MaxOut      int           // max completion tokens (default 1500; headroom for reasoning models)
	Cooldown    time.Duration // circuit-breaker pause after repeated failures (default 30s)
	NoFallback  bool

	mu    sync.Mutex
	fails map[string]int
	until map[string]time.Time
	cache map[string]cacheEntry
}

type cacheEntry struct {
	raw     string // model JSON with placeholders still in it
	by      string
	expires time.Time
}

func (t *Translator) defaults() (total, margin, per time.Duration, maxOut int, cool time.Duration) {
	total, margin, per, maxOut, cool = t.Total, t.Margin, t.PerProvider, t.MaxOut, t.Cooldown
	if total <= 0 {
		total = 8 * time.Second
	}
	if margin <= 0 {
		margin = 400 * time.Millisecond
	}
	if per <= 0 {
		per = 3500 * time.Millisecond
	}
	if maxOut <= 0 {
		maxOut = 1500
	}
	if cool <= 0 {
		cool = 30 * time.Second
	}
	return
}

func (t *Translator) open(name string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return time.Now().Before(t.until[name])
}

func (t *Translator) record(name string, ok bool, cool time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.fails == nil {
		t.fails, t.until = map[string]int{}, map[string]time.Time{}
	}
	if ok {
		t.fails[name] = 0
		return
	}
	if t.fails[name]++; t.fails[name] >= 3 {
		t.until[name] = time.Now().Add(cool)
		t.fails[name] = 0
	}
}

func (t *Translator) cacheGet(key string) (cacheEntry, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.cache[key]
	if ok && time.Now().After(e.expires) {
		delete(t.cache, key)
		return cacheEntry{}, false
	}
	return e, ok
}

func (t *Translator) cachePut(key, raw, by string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cache == nil {
		t.cache = map[string]cacheEntry{}
	}
	if len(t.cache) >= 256 {
		for k := range t.cache { // evict an arbitrary entry; the cache is only an optimisation
			delete(t.cache, k)
			break
		}
	}
	t.cache[key] = cacheEntry{raw: raw, by: by, expires: time.Now().Add(10 * time.Minute)}
}

// extractJSON pulls the first top-level JSON object out of model text (tolerates fences/prose).
func extractJSON(s string) string {
	s = strings.TrimSpace(s)
	i, j := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if i < 0 || j < i {
		return s
	}
	return s[i : j+1]
}

func (t *Translator) build(raw string, m *Masker, question string) (*plan.Plan, error) {
	restored, err := m.Restore(extractJSON(raw))
	if err != nil {
		return nil, err
	}
	p, err := plan.Decode(strings.NewReader(restored))
	if err != nil {
		return nil, err
	}
	p.Question = question
	if len(p.Question) > plan.MaxQuestionSize {
		p.Question = p.Question[:plan.MaxQuestionSize]
	}
	return p, nil
}

var unlimited = quota.New(quota.Limits{})

func (t *Translator) quota() *quota.Manager {
	if t.Quota == nil {
		return unlimited
	}
	return t.Quota
}

// safeComplete converts a provider panic into an error so a reservation can never be leaked.
func safeComplete(ctx context.Context, p Provider, r Request) (resp Response, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = &CallError{Provider: p.Name(), Sent: true, Err: fmt.Errorf("provider panicked")}
		}
	}()
	return p.Complete(ctx, r)
}

// Translate never sends anything but the masked question to a provider, never exceeds the total
// time cap, and falls back to the offline translator when the AI path fails.
func (t *Translator) Translate(ctx context.Context, user, question string) (*Outcome, error) {
	total, margin, per, maxOut, cool := t.defaults()
	start := time.Now()
	clean, mask, err := Sanitize(question)
	if err != nil {
		return nil, err
	}
	out := &Outcome{Sanitized: clean}
	finish := func(o *Outcome, e error) (*Outcome, error) {
		o.Elapsed = time.Since(start)
		return o, e
	}

	ctx, cancelAll := context.WithTimeout(ctx, total)
	defer cancelAll()
	aiDeadline := start.Add(total - margin)
	// The first provider may need a cold TCP+TLS handshake (measured 1.3-2.6s on some networks), so it gets a
	// longer slice; fallbacks get the normal one. An explicit PerProvider applies to every provider.
	first, tried := per, 0
	if t.PerProvider <= 0 {
		first = 5 * time.Second
	}

	if e, ok := t.cacheGet(clean); ok {
		if p, err := t.build(e.raw, mask, question); err == nil {
			out.Plan, out.Source = p, "cache"
			out.Notes = append(out.Notes, "reused a cached plan for the same masked question (no AI call)")
			return finish(out, nil)
		}
	}

	repair := ""
aiPhase:
	for _, prov := range t.Providers {
		if t.open(prov.Name()) {
			out.Notes = append(out.Notes, prov.Name()+": skipped (temporarily disabled after repeated failures)")
			continue
		}
		for attempt := 0; attempt < 2; attempt++ { // attempt 1 = repair of an invalid plan
			remaining := time.Until(aiDeadline)
			if remaining < 300*time.Millisecond || ctx.Err() != nil {
				out.Notes = append(out.Notes, "time budget for AI exhausted")
				break aiPhase
			}
			if attempt == 1 && remaining < 1500*time.Millisecond {
				break
			}
			sys, usr := SystemPrompt, UserPrompt(clean, repair)
			res, err := t.quota().Reserve(user, EstimateTokens(sys, usr, maxOut))
			if err != nil {
				var qe *quota.Error
				if errors.As(err, &qe) {
					out.Notes = append(out.Notes, "AI skipped: "+qe.Error())
				} else {
					out.Notes = append(out.Notes, "AI skipped: quota error")
				}
				break aiPhase // quota is shared: no provider may be called
			}
			d := per
			if tried == 0 {
				d = first
			}
			if remaining < d {
				d = remaining
			}
			tried++
			cctx, cancel := context.WithTimeout(ctx, d)
			resp, err := safeComplete(cctx, prov, Request{System: sys, User: usr, MaxTokens: maxOut})
			cancel()
			if err != nil {
				var ce *CallError
				if errors.As(err, &ce) && !ce.Sent {
					res.Release() // provider rejected it before processing
				} else {
					res.Commit(res.Tokens()) // may have been processed: charge conservatively
				}
				t.record(prov.Name(), false, cool)
				out.Notes = append(out.Notes, err.Error())
				repair = ""
				continue aiPhase // next provider
			}
			if used := resp.TokensIn + resp.TokensOut; used > 0 {
				res.Commit(int64(used))
			} else {
				res.Commit(res.Tokens())
			}
			p, perr := t.build(resp.Text, mask, question)
			if perr == nil {
				t.record(prov.Name(), true, cool)
				t.cachePut(clean, extractJSON(resp.Text), prov.Name())
				out.Plan, out.Source = p, "ai:"+prov.Name()
				return finish(out, nil)
			}
			out.Notes = append(out.Notes, fmt.Sprintf("%s: invalid plan (%s)", prov.Name(), maskText(perr.Error())))
			repair = maskText(perr.Error()) // masked: restored literals never go back to the provider
			if attempt == 1 {
				t.record(prov.Name(), false, cool)
			}
		}
		repair = ""
	}

	if t.NoFallback {
		return finish(out, errors.New("AI translation failed and the offline fallback is disabled"))
	}
	p, ferr := RuleTranslate(question)
	if ferr != nil {
		out.Notes = append(out.Notes, "offline translator: "+ferr.Error())
		return finish(out, ferr)
	}
	out.Plan, out.Source, out.Degraded = p, "offline", true
	out.Notes = append(out.Notes, "used the offline rule-based translator")
	return finish(out, nil)
}
