package emailbatch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	emailanalysis "securityplatform/internal/email/analysis"
	"securityplatform/internal/emailbatch/model"
	"securityplatform/internal/testkit"
)

type fakeAI struct {
	hits atomic.Int64
	fn   func(ctx context.Context, text string) (emailanalysis.Result, error)
}

func (f *fakeAI) Analyze(ctx context.Context, text string) (emailanalysis.Result, error) {
	f.hits.Add(1)
	return f.fn(ctx, text)
}

func phishyAI() *fakeAI {
	return &fakeAI{fn: func(context.Context, string) (emailanalysis.Result, error) {
		return emailanalysis.Result{Verdict: emailanalysis.Phishing, Reasons: []string{"asks for credentials"}}, nil
	}}
}

func setup(t *testing.T, ai *fakeAI, mut func(*Module)) (*testkit.Env, *Module) {
	e := testkit.New(t)
	m := &Module{}
	if ai != nil {
		m.AI = ai
	}
	if mut != nil {
		mut(m)
	}
	m.Register(e.Router)
	return e, m
}

const cleanEML = "From: Alice <alice@example.com>\r\nTo: bob@example.com\r\nSubject: Lunch\r\nContent-Type: text/plain\r\n\r\nSee you at noon.\r\n"
const phishEML = "From: PayPal <support@paypal-secure.example>\r\nTo: bob@example.com\r\nSubject: Verify now\r\nContent-Type: text/html\r\n\r\n<a href=\"http://192.168.4.5/login\">paypal.com</a>\r\n"

func uploadBody(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for name, content := range files {
		w, err := mw.CreateFormFile("files", name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), mw.FormDataContentType()
}

func submit(t *testing.T, c *testkit.Client, query string, files map[string]string) (int, submitResponse) {
	t.Helper()
	body, ct := uploadBody(t, files)
	rec := c.Do("POST", "/api/email/batches"+query, body, map[string]string{"Content-Type": ct})
	var r submitResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &r)
	return rec.Code, r
}

func waitDone(t *testing.T, c *testkit.Client, id string) resultsResponse {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		rec := c.Do("GET", "/api/email/batches/"+id+"/results", nil, nil)
		if rec.Code != 200 {
			t.Fatalf("results: %d %s", rec.Code, rec.Body)
		}
		var r resultsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if r.Done {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatalf("batch %s never finished: %+v", id, r)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func labels(r resultsResponse) []model.Label {
	var out []model.Label
	for _, ev := range r.Events {
		if ev.Type == "file_result" && ev.Verdict != nil {
			out = append(out, ev.Verdict.Label)
		}
	}
	return out
}

func TestOwnerSubmitStreamAndResults(t *testing.T) {
	ai := phishyAI()
	e, _ := setup(t, ai, nil)
	alice := e.As("alice")
	code, r := submit(t, alice, "", map[string]string{"a.eml": cleanEML, "b.eml": phishEML})
	if code != 202 || r.BatchID == "" || r.Total != 2 || !r.AIUsed || r.AINote != "" {
		t.Fatalf("submit: %d %+v", code, r)
	}
	res := waitDone(t, alice, r.BatchID)
	if res.Total != 2 || len(labels(res)) != 2 {
		t.Fatalf("results: %+v", res)
	}
	if ai.hits.Load() != 2 {
		t.Fatalf("provider hits = %d, want 2", ai.hits.Load())
	}
	// SSE replay delivers every event and ends at batch_done.
	rec := alice.Do("GET", r.EventsURL, nil, nil)
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream: %d %v", rec.Code, rec.Header())
	}
	body := rec.Body.String()
	for _, want := range []string{"event: batch_queued", "event: file_result", "event: batch_done"} {
		if !strings.Contains(body, want) {
			t.Fatalf("stream missing %q:\n%s", want, body)
		}
	}
	// Resume with Last-Event-ID skips what was already seen.
	rec = alice.Do("GET", r.EventsURL, nil, map[string]string{"Last-Event-ID": "0"})
	if strings.Contains(rec.Body.String(), "batch_queued") {
		t.Fatalf("resume replayed event 0:\n%s", rec.Body)
	}
}

func TestBatchIsBoundToOwner(t *testing.T) {
	ai := phishyAI()
	e, _ := setup(t, ai, nil)
	alice := e.As("alice")
	_, r := submit(t, alice, "", map[string]string{"a.eml": cleanEML})
	waitDone(t, alice, r.BatchID)

	// Another analyst holding the id gets nothing: the IDOR hole is closed.
	nina := e.As("ninaa")
	if rec := nina.Do("GET", r.EventsURL, nil, nil); rec.Code != 403 {
		t.Fatalf("other user stream: %d", rec.Code)
	}
	if rec := nina.Do("GET", r.ResultsURL, nil, nil); rec.Code != 403 {
		t.Fatalf("other user results: %d", rec.Code)
	}
	// Admin may view results but not stream (policy permit-batch-admin-view).
	carol := e.As("carol")
	if rec := carol.Do("GET", r.ResultsURL, nil, nil); rec.Code != 200 {
		t.Fatalf("admin results: %d", rec.Code)
	}
	if rec := carol.Do("GET", r.EventsURL, nil, nil); rec.Code != 403 {
		t.Fatalf("admin stream: %d, want 403 (owner only)", rec.Code)
	}
	// Auditor and viewer cannot submit or read batches at all.
	for _, user := range []string{"audrey", "victor"} {
		c := e.As(user)
		if code, _ := submit(t, c, "", map[string]string{"a.eml": cleanEML}); code != 403 {
			t.Fatalf("%s submit: %d, want 403", user, code)
		}
		if rec := c.Do("GET", r.ResultsURL, nil, nil); rec.Code != 403 {
			t.Fatalf("%s results: %d, want 403", user, rec.Code)
		}
	}
	// Unknown id is a plain 404.
	if rec := alice.Do("GET", "/api/email/batches/deadbeef/results", nil, nil); rec.Code != 404 {
		t.Fatalf("unknown batch: %d", rec.Code)
	}
}

func TestAIDenialMeansProviderReceivesNothing(t *testing.T) {
	ai := phishyAI()
	e, _ := setup(t, ai, nil)
	// nina has no ai_consent: ai.send is denied, heuristics only.
	code, r := submit(t, e.As("ninaa"), "", map[string]string{"a.eml": cleanEML})
	if code != 202 || r.AIUsed || r.AINote != "ai_not_permitted" {
		t.Fatalf("submit: %d %+v", code, r)
	}
	res := waitDone(t, e.As("ninaa"), r.BatchID)
	if ai.hits.Load() != 0 {
		t.Fatalf("provider received %d calls despite ai.send denial", ai.hits.Load())
	}
	if got := labels(res); len(got) != 1 || got[0] != model.LabelInconclusive {
		t.Fatalf("local-only clean file labels = %v, want [inconclusive]", got)
	}
	// The denial is audited and no email content is in the audit trail.
	denied := false
	for _, ev := range e.Sink.Events() {
		b, _ := json.Marshal(ev)
		if strings.Contains(string(b), "See you at noon") {
			t.Fatalf("audit leaks content: %s", b)
		}
		if ev.Action == "ai.send" && !ev.Allowed {
			denied = true
		}
	}
	if !denied {
		t.Fatal("ai.send denial not audited")
	}
	// ai_egress=none forbids sending even for a consenting user.
	code, r = submit(t, e.As("alice"), "?ai_egress=none", map[string]string{"a.eml": cleanEML})
	if code != 202 || r.AINote != "ai_not_permitted" || ai.hits.Load() != 0 {
		t.Fatalf("egress none: %d %+v hits=%d", code, r, ai.hits.Load())
	}
}

func TestSensitivityAndNetworkRules(t *testing.T) {
	ai := phishyAI()
	e, _ := setup(t, ai, nil)
	alice := e.As("alice") // clearance confidential
	// Sensitivity above clearance is denied at submit.
	if code, _ := submit(t, alice, "?sensitivity=restricted", map[string]string{"a.eml": cleanEML}); code != 403 {
		t.Fatalf("restricted submit by confidential user: %d, want 403", code)
	}
	if code, _ := submit(t, alice, "?sensitivity=bogus", map[string]string{"a.eml": cleanEML}); code != 400 {
		t.Fatalf("bogus sensitivity: %d, want 400", code)
	}
	// Admin (restricted) submits a restricted batch from corp, then the same
	// batch is unreachable from an external address.
	carol := e.As("carol")
	code, r := submit(t, carol, "?sensitivity=restricted", map[string]string{"a.eml": cleanEML})
	if code != 202 {
		t.Fatalf("admin restricted submit: %d", code)
	}
	waitDone(t, carol, r.BatchID)
	ext := e.As("carol")
	ext.Addr = "8.8.8.8:4000"
	if rec := ext.Do("GET", r.ResultsURL, nil, nil); rec.Code != 403 {
		t.Fatalf("restricted results from external: %d, want 403", rec.Code)
	}
	if rec := ext.Do("GET", r.EventsURL, nil, nil); rec.Code != 403 {
		t.Fatalf("restricted stream from external: %d, want 403", rec.Code)
	}
}

func TestOverLimitAndMalformedFiles(t *testing.T) {
	ai := phishyAI()
	e, _ := setup(t, ai, nil)
	alice := e.As("alice")
	files := map[string]string{}
	for i := 0; i < MaxFiles+1; i++ {
		files[fmt.Sprintf("f%02d.eml", i)] = cleanEML
	}
	if code, _ := submit(t, alice, "", files); code != 400 {
		t.Fatalf("21 files: %d, want 400", code)
	}
	if ai.hits.Load() != 0 {
		t.Fatal("over-limit batch reached the provider")
	}
	// Exactly 20 is accepted.
	delete(files, "f20.eml")
	code, r := submit(t, alice, "?use_ai=false", files)
	if code != 202 || r.Total != MaxFiles {
		t.Fatalf("20 files: %d %+v", code, r)
	}
	waitDone(t, alice, r.BatchID)

	// Malformed files become per-file errors; the batch still completes.
	code, r = submit(t, alice, "?use_ai=false", map[string]string{
		"junk.eml": "this is not an email at all\x00\x01\x02",
		"ok.eml":   cleanEML,
	})
	if code != 202 {
		t.Fatalf("malformed submit: %d", code)
	}
	res := waitDone(t, alice, r.BatchID)
	var errs, done int
	for _, ev := range res.Events {
		if ev.Type == "file_result" && ev.Status == model.StatusError {
			errs++
		}
		if ev.Type == "batch_done" && ev.Counts != nil {
			done = ev.Counts.Done + ev.Counts.Errored
		}
	}
	if errs != 1 || done != 2 {
		t.Fatalf("malformed batch: errs=%d counted=%d events=%+v", errs, done, res.Events)
	}
	// No files at all is a 400.
	if code, _ := submit(t, alice, "", map[string]string{}); code != 400 {
		t.Fatalf("empty batch: %d, want 400", code)
	}
}

func TestStreamDisconnectIsSafe(t *testing.T) {
	e, m := setup(t, phishyAI(), nil)
	_ = e
	// A batch that never finishes: the stream must return when the client goes.
	b := newBatch("disconnect-test", Meta{OwnerID: "u-alice", Sensitivity: "internal", AIEgress: "allowed", FileCount: 1}, time.Now())
	m.Store.Add(b)
	b.Publish(model.Event{Type: "batch_started", Total: 1, At: time.Now()})
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "/api/email/batches/disconnect-test/events", nil).WithContext(ctx)
	req.SetPathValue("id", "disconnect-test")
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { m.stream(rec, req, nil); close(done) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not return after client disconnect")
	}
	if !strings.Contains(rec.Body.String(), "batch_started") {
		t.Fatalf("stream body = %q", rec.Body)
	}
}

func TestConcurrentBatchesAndRateLimit(t *testing.T) {
	ai := phishyAI()
	e, _ := setup(t, ai, func(m *Module) { m.RatePerMinute = 100; m.MaxConcurrent = 8 })
	alice := e.As("alice")
	var wg sync.WaitGroup
	ids := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, r := submit(t, alice, "", map[string]string{"a.eml": cleanEML, "b.eml": phishEML})
			if code != 202 {
				t.Errorf("concurrent submit: %d", code)
				return
			}
			ids <- r.BatchID
		}()
	}
	wg.Wait()
	close(ids)
	n := 0
	for id := range ids {
		waitDone(t, alice, id)
		n++
	}
	if n != 8 {
		t.Fatalf("completed %d/8 batches", n)
	}

	// Per-user submission rate limit.
	e2, _ := setup(t, phishyAI(), func(m *Module) { m.RatePerMinute = 2 })
	c := e2.As("alice")
	for i := 0; i < 2; i++ {
		if code, _ := submit(t, c, "?use_ai=false", map[string]string{"a.eml": cleanEML}); code != 202 {
			t.Fatalf("submit %d: %d", i, code)
		}
	}
	if code, _ := submit(t, c, "?use_ai=false", map[string]string{"a.eml": cleanEML}); code != 429 {
		t.Fatalf("third submit in a minute: %d, want 429", code)
	}
	// Another user is unaffected.
	if code, _ := submit(t, e2.As("ninaa"), "?use_ai=false", map[string]string{"a.eml": cleanEML}); code != 202 {
		t.Fatalf("other user submit: %d", code)
	}
}

func TestStoreBoundsAndTTL(t *testing.T) {
	s := NewStore(2, time.Minute)
	now := time.Now()
	s.now = func() time.Time { return now }
	for _, id := range []string{"a", "b", "c"} {
		s.Add(newBatch(id, Meta{OwnerID: "u"}, now))
	}
	if s.Len() != 2 {
		t.Fatalf("store len = %d, want 2", s.Len())
	}
	if _, ok := s.Get("a"); ok {
		t.Fatal("oldest batch not evicted")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := s.Get("c"); ok {
		t.Fatal("expired batch still returned")
	}
}
