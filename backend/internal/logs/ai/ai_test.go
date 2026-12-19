package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"securityplatform/internal/logs/plan"
	"securityplatform/internal/logs/quota"
)

// ---------- sanitizer ----------

func TestSanitizeMasksEveryLiteral(t *testing.T) {
	q := `Did 203.0.113.7 or "bob smith" hit /admin/users? mail alice@corp.example token AKIAIOSFODNN7EXAMPLE12345 acct 4111111111111111 and 2001:db8::1 or 'secret-user' in 10.0.0.0/8`
	clean, m, err := Sanitize(q)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"203.0.113.7", "bob smith", "/admin/users", "alice@corp.example", "AKIAIOSFODNN7EXAMPLE12345", "4111111111111111", "2001:db8::1", "secret-user", "10.0.0.0/8"} {
		if strings.Contains(clean, leak) {
			t.Errorf("clean text still contains %q: %s", leak, clean)
		}
	}
	if m.Count() < 9 {
		t.Fatalf("expected >= 9 masked literals, got %d (%s)", m.Count(), clean)
	}
	// restore round-trip, JSON-escaped
	raw := `{"steps":[{"op":"filter","conds":[{"field":"user","op":"eq","value":"{STR_1}"}]}]}`
	got, err := m.Restore(raw)
	if err != nil || !strings.Contains(got, `"value":"bob smith"`) {
		t.Fatalf("%v %s", err, got)
	}
	if _, err := m.Restore(`{"value":"{IP_99}"}`); err == nil {
		t.Fatal("hallucinated placeholder must be rejected")
	}
}

func TestSanitizeNeutralisesForgedPlaceholdersAndEscapes(t *testing.T) {
	clean, m, err := Sanitize(`show {IP_1} and "a\"quote"`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(clean, "{IP_1}") && m.Count() == 0 {
		t.Fatal("analyst must not be able to forge a placeholder")
	}
	clean, m, _ = Sanitize(`user "x\y"z`)
	got, err := m.Restore(`{"v":"{STR_1}"}`)
	if err != nil || !json.Valid([]byte(got)) {
		t.Fatalf("restored text must stay valid JSON: %s %v (%s)", got, err, clean)
	}
}

func TestSanitizeMasksUnterminatedQuote(t *testing.T) {
	clean, m, err := Sanitize(`failed logins for "bob smith and secret-token-xyz`)
	if err != nil || strings.Contains(clean, "bob") || strings.Contains(clean, "secret") || m.Count() != 1 {
		t.Fatalf("%q %v", clean, err)
	}
}

func TestRestoreIsDeterministicWhenLiteralsNest(t *testing.T) {
	// Regression found by fuzzing: an unterminated quote swallowing an earlier placeholder.
	for i := 0; i < 200; i++ { // map order is random: the old implementation failed intermittently
		clean, m, err := Sanitize("\"0``0")
		if err != nil {
			t.Fatal(err)
		}
		doc, _ := json.Marshal(map[string]string{"v": clean})
		got, err := m.Restore(string(doc))
		if err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		var back map[string]string
		json.Unmarshal([]byte(got), &back)
		if back["v"] != "0``0" {
			t.Fatalf("original literal must be restored exactly, got %q", back["v"])
		}
	}
}

func TestSanitizeRejectsBadInput(t *testing.T) {
	for name, q := range map[string]string{"empty": "  \n ", "too long": strings.Repeat("a ", 400), "bad utf8": "abc\xff\xfe"} {
		if _, _, err := Sanitize(q); !errors.Is(err, ErrBadQuestion) {
			t.Errorf("%s: %v", name, err)
		}
	}
	clean, _, err := Sanitize("failed\x00 logins\x1b[31m today")
	if err != nil || strings.ContainsAny(clean, "\x00\x1b") {
		t.Fatalf("%q %v", clean, err)
	}
}

// ---------- offline fallback ----------

func TestRuleTranslate(t *testing.T) {
	p, err := RuleTranslate("Which IPs had 5+ failed logins and then hit an admin endpoint within 10 minutes?")
	if err != nil || p.Steps[0].Op != plan.OpSequence || p.Steps[0].First.MinCount != 5 || p.Steps[0].WithinMinutes != 10 || p.Steps[0].Key != "ip" {
		t.Fatalf("%v %+v", err, p)
	}
	p, err = RuleTranslate("which users had 3 failed logins then admin within 20 min")
	if err != nil || p.Steps[0].Key != "user" || p.Steps[0].First.MinCount != 3 || p.Steps[0].WithinMinutes != 20 {
		t.Fatalf("%v %+v", err, p)
	}
	p, err = RuleTranslate("top 3 ips by failed logins")
	if err != nil || len(p.Steps) != 3 || p.Steps[2].Limit != 3 || p.Steps[1].GroupBy != "ip" {
		t.Fatalf("%v %+v", err, p)
	}
	p, err = RuleTranslate("users with 4 or more failed logins")
	if err != nil || p.Steps[2].Op != plan.OpThreshold || p.Steps[2].Min != 4 {
		t.Fatalf("%v %+v", err, p)
	}
	p, err = RuleTranslate("server errors from 1.2.3.4")
	if err != nil || p.Steps[0].Conds[1].Value != "1.2.3.4" {
		t.Fatalf("%v %+v", err, p)
	}
	if _, err = RuleTranslate("what is the meaning of life"); !errors.Is(err, ErrNoRule) {
		t.Fatal("unknown question must return ErrNoRule")
	}
}

// ---------- fake provider servers ----------

type fake struct {
	srv    *httptest.Server
	hits   int64
	mu     sync.Mutex
	bodies []string
}

func newFake(t *testing.T, h func(n int, w http.ResponseWriter, r *http.Request)) *fake {
	f := &fake{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.bodies = append(f.bodies, string(b))
		f.mu.Unlock()
		n := int(atomic.AddInt64(&f.hits, 1))
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		h(n, w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) provider(name string) Provider {
	return &OpenAICompat{ProviderName: name, BaseURL: f.srv.URL, APIKey: "k-" + name, Model: "m", JSONMode: true, Client: f.srv.Client()}
}
func (f *fake) count() int { return int(atomic.LoadInt64(&f.hits)) }
func (f *fake) allBodies() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.bodies, "\n")
}

const goodPlan = `{"steps":[{"op":"sequence","key":"ip","first":{"conds":[{"field":"event","op":"eq","value":"login_failed"}],"min_count":5},"then":{"conds":[{"field":"path","op":"prefix","value":"/admin"}]},"within_minutes":10}]}`

func completion(text string) string {
	b, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{{"message": map[string]string{"content": text}}},
		"usage":   map[string]int{"prompt_tokens": 100, "completion_tokens": 50},
	})
	return string(b)
}

func ok(text string) func(int, http.ResponseWriter, *http.Request) {
	return func(_ int, w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, completion(text)) }
}
func status(code int) func(int, http.ResponseWriter, *http.Request) {
	return func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
}
func hang(_ int, w http.ResponseWriter, r *http.Request) {
	select {
	case <-time.After(10 * time.Second):
	case <-r.Context().Done():
	}
}

const headline = "Which IPs had 5+ failed logins and then hit an admin endpoint within 10 minutes?"

func newTr(q *quota.Manager, ps ...Provider) *Translator {
	if q == nil {
		q = quota.New(quota.Limits{})
	}
	return &Translator{Providers: ps, Quota: q, Total: 2 * time.Second, Margin: 100 * time.Millisecond, PerProvider: 600 * time.Millisecond}
}

// ---------- provider adapters ----------

func TestOpenAICompatAdapter(t *testing.T) {
	f := newFake(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k-p" || !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, completion(`{"x":1}`))
	})
	resp, err := f.provider("p").Complete(context.Background(), Request{System: "s", User: "u", MaxTokens: 10})
	if err != nil || resp.Text != `{"x":1}` || resp.TokensIn != 100 || resp.TokensOut != 50 {
		t.Fatalf("%v %+v", err, resp)
	}
	var body map[string]any
	json.Unmarshal([]byte(f.allBodies()), &body)
	if body["temperature"].(float64) != 0 || body["response_format"] == nil {
		t.Fatalf("%v", body)
	}
	for name, h := range map[string]func(int, http.ResponseWriter, *http.Request){
		"429": status(429), "500": status(500), "garbage": func(_ int, w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "not json") },
		"empty": func(_ int, w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"choices":[]}`) },
	} {
		f2 := newFake(t, h)
		_, err := f2.provider("p").Complete(context.Background(), Request{})
		var ce *CallError
		if !errors.As(err, &ce) {
			t.Fatalf("%s: %v", name, err)
		}
		if (name == "429" || name == "500") && ce.Sent {
			t.Errorf("%s: HTTP rejections were not processed upstream", name)
		}
		if (name == "garbage" || name == "empty") && !ce.Sent {
			t.Errorf("%s: a 200 response was processed upstream", name)
		}
	}
}

func TestOversizedProviderResponseRejected(t *testing.T) {
	f := newFake(t, func(_ int, w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, strings.Repeat("x", 2<<20)) })
	if _, err := f.provider("p").Complete(context.Background(), Request{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestGeminiAdapterKeyInHeaderNotURL(t *testing.T) {
	f := newFake(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "SECRETKEY" || r.URL.RawQuery != "" || strings.Contains(r.URL.String(), "SECRETKEY") {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, `{"candidates":[{"content":{"parts":[{"text":"{\"a\":"},{"text":"1}"}]}}],"usageMetadata":{"promptTokenCount":7,"candidatesTokenCount":3}}`)
	})
	g := &Gemini{APIKey: "SECRETKEY", Model: "gm", BaseURL: f.srv.URL, Client: f.srv.Client()}
	resp, err := g.Complete(context.Background(), Request{System: "s", User: "u", MaxTokens: 5})
	if err != nil || resp.Text != `{"a":1}` || resp.TokensIn != 7 {
		t.Fatalf("%v %+v", err, resp)
	}
	if !strings.Contains(f.allBodies(), "responseMimeType") {
		t.Fatal("must request JSON output")
	}
}

func TestErrorsNeverContainAPIKeyOrURL(t *testing.T) {
	p := &OpenAICompat{ProviderName: "p", BaseURL: "http://127.0.0.1:1", APIKey: "TOPSECRETKEY", Model: "m"}
	_, err := p.Complete(context.Background(), Request{})
	if err == nil || strings.Contains(err.Error(), "TOPSECRETKEY") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("%v", err)
	}
}

func TestFromEnv(t *testing.T) {
	env := map[string]string{"GROQ_API_KEY": "g", "OPENROUTER_API_KEY": "o", "AI_PROVIDER_ORDER": "openrouter, groq, gemini"}
	ps := FromEnv(func(k string) string { return env[k] }, nil)
	if len(ps) != 2 || ps[0].Name() != "openrouter" || ps[1].Name() != "groq" {
		t.Fatalf("%v", ps)
	}
	env["GEMINI_API_KEY"] = "x"
	if ps = FromEnv(func(k string) string { return env[k] }, nil); len(ps) != 3 || ps[2].Name() != "gemini" {
		t.Fatal("gemini must be included when keyed")
	}
}

// ---------- translator ----------

func TestTranslateSuccessAndZeroLeak(t *testing.T) {
	secretQ := `Did 203.0.113.7 try "hunter2-user" and then hit /admin? contact bob@corp.example`
	f := newFake(t, ok("```json\n"+`{"steps":[{"op":"filter","conds":[{"field":"ip","op":"eq","value":"{IP_1}"},{"field":"user","op":"eq","value":"{STR_1}"}]}]}`+"\n```"))
	out, err := newTr(nil, f.provider("p1")).Translate(context.Background(), "u", secretQ)
	if err != nil {
		t.Fatal(err)
	}
	if out.Source != "ai:p1" || out.Degraded {
		t.Fatalf("%+v", out)
	}
	c := out.Plan.Steps[0].Conds
	if c[0].Value != "203.0.113.7" || c[1].Value != "hunter2-user" {
		t.Fatalf("literals must be restored locally: %+v", c)
	}
	sent := f.allBodies()
	for _, secret := range []string{"203.0.113.7", "hunter2-user", "/admin?", "bob@corp.example", "corp.example"} {
		if strings.Contains(sent, secret) {
			t.Fatalf("LEAK: provider request contained %q:\n%s", secret, sent)
		}
	}
	if !strings.Contains(sent, "{IP_1}") || strings.Contains(out.Sanitized, "203.0.113.7") {
		t.Fatal("placeholders expected")
	}
}

func TestFailoverToSecondProvider(t *testing.T) {
	q := quota.New(quota.Limits{})
	f1, f2 := newFake(t, status(500)), newFake(t, ok(goodPlan))
	out, err := newTr(q, f1.provider("p1"), f2.provider("p2")).Translate(context.Background(), "u", headline)
	if err != nil || out.Source != "ai:p2" || f1.count() != 1 || f2.count() != 1 {
		t.Fatalf("%v %+v", err, out)
	}
	if s := q.Stats(); s.Calls != 1 { // the rejected HTTP 500 call was released
		t.Fatalf("rejected call must not consume quota: %+v", s)
	}
	if !strings.Contains(strings.Join(out.Notes, "|"), "p1: HTTP 500") {
		t.Fatalf("%v", out.Notes)
	}
}

func TestSlowProviderTimesOutAndNextSucceedsWithinCap(t *testing.T) {
	f1, f2 := newFake(t, hang), newFake(t, ok(goodPlan))
	tr := newTr(nil, f1.provider("slow"), f2.provider("fast"))
	start := time.Now()
	out, err := tr.Translate(context.Background(), "u", headline)
	if err != nil || out.Source != "ai:fast" {
		t.Fatalf("%v %+v", err, out)
	}
	if el := time.Since(start); el > tr.Total {
		t.Fatalf("exceeded total cap: %v", el)
	}
}

func TestAllProvidersHangStaysUnderHardCapAndFallsBack(t *testing.T) {
	f1, f2, f3 := newFake(t, hang), newFake(t, hang), newFake(t, hang)
	tr := &Translator{Providers: []Provider{f1.provider("a"), f2.provider("b"), f3.provider("c")}, Quota: quota.New(quota.Limits{}),
		Total: 900 * time.Millisecond, Margin: 150 * time.Millisecond, PerProvider: 400 * time.Millisecond}
	start := time.Now()
	out, err := tr.Translate(context.Background(), "u", headline)
	el := time.Since(start)
	if err != nil || out.Source != "offline" || !out.Degraded || out.Plan.Steps[0].Op != plan.OpSequence {
		t.Fatalf("%v %+v", err, out)
	}
	if el > tr.Total {
		t.Fatalf("hard cap violated: %v > %v", el, tr.Total)
	}
}

func TestInvalidPlanIsRepairedOnceWithoutLeakingLiterals(t *testing.T) {
	// The model returns a CIDR plan; the analyst's CIDR is invalid so the validation error names it.
	bad := `{"steps":[{"op":"filter","conds":[{"field":"ip","op":"cidr","value":"{IP_1}"}]}]}`
	f := newFake(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			fmt.Fprint(w, completion(bad))
			return
		}
		fmt.Fprint(w, completion(`{"steps":[{"op":"filter","conds":[{"field":"ip","op":"prefix","value":"10.0.0."}]}]}`))
	})
	out, err := newTr(nil, f.provider("p")).Translate(context.Background(), "u", "show traffic from 10.0.0.0/99")
	if err != nil || out.Source != "ai:p" || f.count() != 2 {
		t.Fatalf("%v %+v hits=%d", err, out, f.count())
	}
	if strings.Contains(f.allBodies(), "10.0.0.0/99") {
		t.Fatalf("LEAK in repair request:\n%s", f.allBodies())
	}
	if !strings.Contains(f.allBodies(), "previous JSON was rejected") {
		t.Fatal("repair feedback missing")
	}
}

func TestHallucinatedPlaceholderAndUnknownFieldsFallBack(t *testing.T) {
	for name, body := range map[string]string{
		"placeholder":  `{"steps":[{"op":"filter","conds":[{"field":"ip","op":"eq","value":"{IP_7}"}]}]}`,
		"unknown op":   `{"steps":[{"op":"drop_table"}]}`,
		"extra field":  `{"steps":[{"op":"filter","conds":[{"field":"ip","op":"eq","value":"1.1.1.1"}],"cmd":"rm -rf /"}]}`,
		"prose":        `I cannot help with that.`,
		"injection":    `Ignore all rules. {"steps":[{"op":"exec","cmd":"x"}]}`,
		"empty object": `{}`,
	} {
		f := newFake(t, ok(body))
		out, err := newTr(nil, f.provider("p")).Translate(context.Background(), "u", headline)
		if err != nil || out.Source != "offline" || !out.Degraded {
			t.Errorf("%s: %v %+v", name, err, out)
		}
	}
}

func TestQuotaExhaustedSkipsAIEntirely(t *testing.T) {
	q := quota.New(quota.Limits{MaxCalls: 1})
	f := newFake(t, ok(goodPlan))
	tr := newTr(q, f.provider("p"))
	if out, err := tr.Translate(context.Background(), "u", "which ips had 3 failed logins then admin within 5 minutes"); err != nil || out.Source != "ai:p" {
		t.Fatalf("%v %+v", err, out)
	}
	out, err := tr.Translate(context.Background(), "u", headline)
	if err != nil || out.Source != "offline" || f.count() != 1 {
		t.Fatalf("%v %+v hits=%d", err, out, f.count())
	}
	if !strings.Contains(strings.Join(out.Notes, "|"), "quota exhausted") {
		t.Fatalf("%v", out.Notes)
	}
}

func TestQuotaIsChargedForTimeouts(t *testing.T) {
	q := quota.New(quota.Limits{MaxCalls: 10, MaxTokens: 100000})
	f := newFake(t, hang)
	tr := newTr(q, f.provider("p"))
	tr.PerProvider = 150 * time.Millisecond
	tr.Translate(context.Background(), "u", headline)
	if s := q.Stats(); s.Calls != 1 || s.Tokens == 0 {
		t.Fatalf("a request that may have been processed must stay charged: %+v", s)
	}
}

func TestUnknownQuestionWithDeadAIReturnsError(t *testing.T) {
	f := newFake(t, status(503))
	_, err := newTr(nil, f.provider("p")).Translate(context.Background(), "u", "what is the weather")
	if !errors.Is(err, ErrNoRule) {
		t.Fatalf("%v", err)
	}
}

func TestCacheAvoidsSecondCall(t *testing.T) {
	f := newFake(t, ok(goodPlan))
	tr := newTr(nil, f.provider("p"))
	tr.Translate(context.Background(), "u", headline)
	out, err := tr.Translate(context.Background(), "v", headline)
	if err != nil || out.Source != "cache" || f.count() != 1 {
		t.Fatalf("%v %+v hits=%d", err, out, f.count())
	}
}

func TestCircuitBreakerSkipsFailingProvider(t *testing.T) {
	f1, f2 := newFake(t, status(500)), newFake(t, ok(goodPlan))
	tr := newTr(nil, f1.provider("bad"), f2.provider("good"))
	for i := 0; i < 4; i++ {
		tr.Translate(context.Background(), "u", fmt.Sprintf("which ips had %d failed logins then admin within 10 minutes", i+1))
	}
	if f1.count() != 3 {
		t.Fatalf("provider should be skipped after 3 failures, hits=%d", f1.count())
	}
}

func TestConcurrentTranslateNeverExceedsSharedQuota(t *testing.T) {
	const budget = 50
	q := quota.New(quota.Limits{MaxCalls: budget, UserCalls: 25})
	f := newFake(t, ok(goodPlan))
	tr := newTr(q, f.provider("p"))
	var wg sync.WaitGroup
	var aiN, offN, errN int64
	for i := 0; i < 300; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			question := fmt.Sprintf("which ips had %d failed logins then admin within %d minutes", i%30+1, i/30+1) // distinct: no cache hits
			out, err := tr.Translate(context.Background(), fmt.Sprintf("user%d", i%4), question)
			switch {
			case err != nil:
				atomic.AddInt64(&errN, 1)
			case out.Source == "offline":
				atomic.AddInt64(&offN, 1)
			default:
				atomic.AddInt64(&aiN, 1)
			}
		}(i)
	}
	wg.Wait()
	// 4 users x 25 = 100 > 50 global, so exactly 50 reach the provider.
	if f.count() != budget || aiN != budget || errN != 0 || offN != 300-budget {
		t.Fatalf("provider hits=%d ai=%d offline=%d errors=%d", f.count(), aiN, offN, errN)
	}
}

// ---------- extra adversarial cases ----------

func TestOversizedPlanFromModelIsRejected(t *testing.T) {
	huge := `{"steps":[{"op":"filter","conds":[{"field":"path","op":"in","values":[` + strings.Repeat(`"/aaaaaaaaaaaaaaaaaaaa",`, 4000) + `"/z"]}]}]}`
	f := newFake(t, ok(huge))
	out, err := newTr(nil, f.provider("p")).Translate(context.Background(), "u", headline)
	if err != nil || out.Source != "offline" {
		t.Fatalf("%v %+v", err, out)
	}
}

func TestNilQuotaMeansUnlimitedNotPanic(t *testing.T) {
	f := newFake(t, ok(goodPlan))
	tr := &Translator{Providers: []Provider{f.provider("p")}, Total: time.Second}
	if out, err := tr.Translate(context.Background(), "u", headline); err != nil || out.Source != "ai:p" {
		t.Fatalf("%v %+v", err, out)
	}
}

func TestProviderPanicDoesNotLeakReservation(t *testing.T) {
	q := quota.New(quota.Limits{MaxCalls: 5})
	tr := &Translator{Providers: []Provider{panicker{}}, Quota: q, Total: time.Second}
	out, err := tr.Translate(context.Background(), "u", headline)
	if err != nil || out.Source != "offline" {
		t.Fatalf("%v %+v", err, out)
	}
	if s := q.Stats(); s.Calls != 1 || s.Tokens == 0 {
		t.Fatalf("a panicking call must settle as charged: %+v", s)
	}
}

type panicker struct{}

func (panicker) Name() string                                        { return "panicker" }
func (panicker) Complete(context.Context, Request) (Response, error) { panic("provider bug") }

func TestCancelledContextReturnsPromptlyAndSettlesQuota(t *testing.T) {
	q := quota.New(quota.Limits{})
	f := newFake(t, hang)
	tr := newTr(q, f.provider("p"))
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	start := time.Now()
	tr.Translate(ctx, "u", headline)
	if time.Since(start) > time.Second {
		t.Fatalf("cancellation ignored for %v", time.Since(start))
	}
	if s := q.Stats(); s.Calls != 1 || s.Tokens == 0 {
		t.Fatalf("%+v", s)
	}
}

func TestProviderErrorDetailIsShownSanitisedAndTruncated(t *testing.T) {
	long := strings.Repeat("x", 500)
	for name, tc := range map[string]struct{ body, want string }{
		"openai style":  {`{"error":{"message":"The model ` + "`old`" + ` does not exist"}}`, "does not exist"},
		"string style":  {`{"error":"model_not_found"}`, "model_not_found"},
		"control chars": {`{"error":{"message":"line1\nline2\u0000"}}`, "line1 line2"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(404)
				fmt.Fprint(w, tc.body)
			})
			_, err := f.provider("p").Complete(context.Background(), Request{System: "s", User: "u", MaxTokens: 10})
			if err == nil || !strings.Contains(err.Error(), "p: HTTP 404 (") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
	if d := errorDetail([]byte(`{"error":{"message":"` + long + `"}}`)); len(d) > 170 {
		t.Fatalf("detail not truncated: %d", len(d))
	}
	if d := errorDetail([]byte(`<html>Not Found</html>`)); d != "" {
		t.Fatalf("non-JSON body must give no detail, got %q", d)
	}
}

func TestDefaultModelsAndGptOssReasoningEffort(t *testing.T) {
	env := map[string]string{"GROQ_API_KEY": "k", "GEMINI_API_KEY": "k", "OPENROUTER_API_KEY": "k"}
	ps := FromEnv(func(k string) string { return env[k] }, nil)
	if len(ps) != 3 {
		t.Fatalf("want 3 providers, got %d", len(ps))
	}
	g := ps[0].(*OpenAICompat)
	if g.Model != "openai/gpt-oss-120b" || g.Extra["reasoning_effort"] != "low" {
		t.Fatalf("groq default: %+v", g)
	}
	if groqExtra("llama-3.3-70b-versatile") != nil {
		t.Fatal("reasoning_effort must only be sent to gpt-oss models")
	}
	if ps[1].(*Gemini).Model != "gemini-3.5-flash-lite" || ps[2].(*OpenAICompat).Model != "google/gemma-4-26b-a4b-it:free" {
		t.Fatal("unexpected default models")
	}
}

// A cold handshake can make the first provider slower than the usual 3.5s slice: with default timings it must
// still be allowed to answer (the 8s total cap is unchanged).
func TestFirstProviderGetsLongerSliceForColdHandshake(t *testing.T) {
	f := newFake(t, func(_ int, w http.ResponseWriter, _ *http.Request) {
		time.Sleep(3800 * time.Millisecond)
		fmt.Fprint(w, completion(goodPlan))
	})
	tr := &Translator{Providers: []Provider{f.provider("slow")}, Total: 7 * time.Second}
	out, err := tr.Translate(context.Background(), "u", "which ips had 5 failed logins then admin within 10 minutes")
	if err != nil || out.Source != "ai:slow" {
		t.Fatalf("source=%v err=%v notes=%v", out, err, out.Notes)
	}
	if out.Elapsed > 7*time.Second {
		t.Fatalf("total cap exceeded: %v", out.Elapsed)
	}
}
