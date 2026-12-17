package abac

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustLoad(t testing.TB, e *Engine, js string) {
	t.Helper()
	if err := e.LoadJSON([]byte(js)); err != nil {
		t.Fatalf("load: %v", err)
	}
}

func req(action string, res Attrs) Request {
	return Request{Subject: Attrs{"id": "u1", "role": "analyst"}, Resource: res, Environment: Attrs{}, Action: action}
}

func TestNothingLoadedDeniesEverything(t *testing.T) {
	e := New(nil)
	if d := e.Decide(req("x.y", Attrs{"type": "t"})); d.Allowed || d.Reason != ReasonNoPolicySet {
		t.Fatalf("%+v", d)
	}
}

func TestMalformedRequestsAreDenied(t *testing.T) {
	e := New(nil)
	mustLoad(t, e, `{"policies":[{"id":"all","effect":"permit","actions":["*"]}]}`)
	if d := e.Decide(req("a.b", Attrs{"type": "t"})); !d.Allowed {
		t.Fatalf("control case must be allowed: %+v", d)
	}
	for name, r := range map[string]Request{
		"empty action":       req("", Attrs{"type": "t"}),
		"no resource type":   req("a.b", Attrs{"id": "1"}),
		"empty type":         req("a.b", Attrs{"type": ""}),
		"non-string type":    req("a.b", Attrs{"type": 5}),
		"nil resource attrs": req("a.b", nil),
	} {
		if d := e.Decide(r); d.Allowed || d.Reason != ReasonMalformed {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

func TestForbidOverridesPermit(t *testing.T) {
	e := New(nil)
	mustLoad(t, e, `{"policies":[
	  {"id":"allow","effect":"permit","actions":["read"]},
	  {"id":"block","effect":"forbid","actions":["read"],"when":[{"attr":"subject.role","op":"eq","value":"analyst"}]}]}`)
	d := e.Decide(req("read", Attrs{"type": "t"}))
	if d.Allowed || len(d.Forbids) != 1 || d.Forbids[0] != "block" || len(d.Permits) != 1 {
		t.Fatalf("%+v", d)
	}
}

func TestFailClosedForbidVersusPermit(t *testing.T) {
	e := New(nil)
	// The forbid reads an attribute the request does not have: it must apply.
	mustLoad(t, e, `{"policies":[
	  {"id":"allow","effect":"permit","actions":["read"]},
	  {"id":"block","effect":"forbid","actions":["read"],"when":[{"attr":"environment.zone","op":"eq","value":"bad"}]}]}`)
	d := e.Decide(req("read", Attrs{"type": "t"}))
	if d.Allowed || len(d.Errors) != 1 || !strings.Contains(d.Errors[0], "environment.zone") {
		t.Fatalf("%+v", d)
	}
	// A permit with the same problem simply does not apply.
	mustLoad(t, e, `{"policies":[{"id":"allow","effect":"permit","actions":["read"],"when":[{"attr":"environment.zone","op":"eq","value":"good"}]}]}`)
	d = e.Decide(req("read", Attrs{"type": "t"}))
	if d.Allowed || d.Reason != ReasonNoPermit || len(d.Errors) != 1 {
		t.Fatalf("%+v", d)
	}
	// An earlier false condition short-circuits before the broken one: not an error.
	mustLoad(t, e, `{"policies":[{"id":"block","effect":"forbid","actions":["read"],"when":[
	  {"attr":"subject.role","op":"eq","value":"admin"},{"attr":"environment.zone","op":"eq","value":"bad"}]},
	  {"id":"allow","effect":"permit","actions":["read"]}]}`)
	if d := e.Decide(req("read", Attrs{"type": "t"})); !d.Allowed || len(d.Errors) != 0 {
		t.Fatalf("%+v", d)
	}
}

func TestOperators(t *testing.T) {
	levels := `"levels":["low","mid","high"],`
	type tc struct {
		cond string
		subj Attrs
		want bool
		err  bool
	}
	cases := []tc{
		{`{"attr":"subject.n","op":"eq","value":5}`, Attrs{"n": 5}, true, false},
		{`{"attr":"subject.n","op":"eq","value":5}`, Attrs{"n": int64(5)}, true, false},
		{`{"attr":"subject.n","op":"eq","value":5}`, Attrs{"n": 5.0}, true, false},
		{`{"attr":"subject.n","op":"neq","value":5}`, Attrs{"n": 6}, true, false},
		{`{"attr":"subject.n","op":"gt","value":5}`, Attrs{"n": 6}, true, false},
		{`{"attr":"subject.n","op":"gt","value":5}`, Attrs{"n": 5}, false, false},
		{`{"attr":"subject.n","op":"gte","value":5}`, Attrs{"n": 5}, true, false},
		{`{"attr":"subject.n","op":"lt","value":5}`, Attrs{"n": 4}, true, false},
		{`{"attr":"subject.n","op":"lte","value":5}`, Attrs{"n": 6}, false, false},
		{`{"attr":"subject.s","op":"eq","value":"a"}`, Attrs{"s": "a"}, true, false},
		{`{"attr":"subject.s","op":"eq","value":"a"}`, Attrs{"s": "A"}, false, false}, // case sensitive
		{`{"attr":"subject.b","op":"eq","value":true}`, Attrs{"b": true}, true, false},
		{`{"attr":"subject.b","op":"eq","value":false}`, Attrs{"b": false}, true, false},
		{`{"attr":"subject.s","op":"in","value":["a","b"]}`, Attrs{"s": "b"}, true, false},
		{`{"attr":"subject.s","op":"in","value":["a","b"]}`, Attrs{"s": "c"}, false, false},
		{`{"attr":"subject.s","op":"not_in","value":["a","b"]}`, Attrs{"s": "c"}, true, false},
		{`{"attr":"subject.s","op":"not_in","value":["a","b"]}`, Attrs{"s": "a"}, false, false},
		{`{"attr":"subject.l","op":"level_gte","value":"mid"}`, Attrs{"l": "high"}, true, false},
		{`{"attr":"subject.l","op":"level_gte","value":"mid"}`, Attrs{"l": "mid"}, true, false},
		{`{"attr":"subject.l","op":"level_gte","value":"mid"}`, Attrs{"l": "low"}, false, false},
		{`{"attr":"subject.l","op":"level_lt","value":"mid"}`, Attrs{"l": "low"}, true, false},
		// errors: missing attribute, wrong type, unknown level, unsupported attribute type
		{`{"attr":"subject.n","op":"eq","value":5}`, Attrs{}, false, true},
		{`{"attr":"subject.n","op":"eq","value":5}`, Attrs{"n": "5"}, false, true},
		{`{"attr":"subject.s","op":"in","value":["a"]}`, Attrs{"s": 3}, false, true},
		{`{"attr":"subject.n","op":"gt","value":5}`, Attrs{"n": "9"}, false, true},
		{`{"attr":"subject.l","op":"level_gte","value":"mid"}`, Attrs{"l": "ultra"}, false, true},
		{`{"attr":"subject.l","op":"level_gte","value":"mid"}`, Attrs{"l": 3}, false, true},
		{`{"attr":"subject.n","op":"eq","value":5}`, Attrs{"n": []string{"5"}}, false, true},
	}
	for i, c := range cases {
		e := New(nil)
		mustLoad(t, e, fmt.Sprintf(`{%s"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[%s]}]}`, levels, c.cond))
		d := e.Decide(Request{Subject: c.subj, Resource: Attrs{"type": "t"}, Action: "a"})
		if d.Allowed != c.want || (len(d.Errors) > 0) != c.err {
			t.Errorf("case %d %s with %v: %+v", i, c.cond, c.subj, d)
		}
	}
}

func TestRefComparisons(t *testing.T) {
	e := New(nil)
	mustLoad(t, e, `{"levels":["low","mid","high"],"policies":[
	  {"id":"same","effect":"permit","actions":["a"],"when":[{"attr":"subject.dept","op":"eq","ref":"resource.dept"},{"attr":"subject.c","op":"level_gte","ref":"resource.s"}]}]}`)
	ok := Request{Subject: Attrs{"dept": "x", "c": "high"}, Resource: Attrs{"type": "t", "dept": "x", "s": "mid"}, Action: "a"}
	if !e.Decide(ok).Allowed {
		t.Fatal("same dept and enough clearance must be allowed")
	}
	bad := ok
	bad.Resource = Attrs{"type": "t", "dept": "y", "s": "mid"}
	if e.Decide(bad).Allowed {
		t.Fatal("other department must be denied")
	}
	bad.Resource = Attrs{"type": "t", "dept": "x", "s": "unknown-level"}
	if d := e.Decide(bad); d.Allowed || len(d.Errors) == 0 {
		t.Fatalf("an unknown resource level must not permit: %+v", d)
	}
}

func TestResourceTypeScoping(t *testing.T) {
	e := New(nil)
	mustLoad(t, e, `{"policies":[{"id":"p","effect":"permit","actions":["a"],"resource_types":["doc"]}]}`)
	if !e.Decide(req("a", Attrs{"type": "doc"})).Allowed || e.Decide(req("a", Attrs{"type": "other"})).Allowed {
		t.Fatal("policy must apply to its resource type only")
	}
}

func TestParseRejects(t *testing.T) {
	long := strings.Repeat("a", 65)
	many := make([]string, MaxPolicies+1)
	for i := range many {
		many[i] = fmt.Sprintf(`{"id":"p%d","effect":"permit","actions":["a"]}`, i)
	}
	bad := map[string]string{
		"not json":             `nope`,
		"trailing data":        `{"policies":[]} {}`,
		"unknown top field":    `{"policies":[],"x":1}`,
		"unknown policy field": `{"policies":[{"id":"p","effect":"permit","actions":["a"],"x":1}]}`,
		"unknown cond field":   `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"eq","value":1,"x":1}]}]}`,
		"bad id":               `{"policies":[{"id":"Bad Id","effect":"permit","actions":["a"]}]}`,
		"long id":              `{"policies":[{"id":"` + long + `","effect":"permit","actions":["a"]}]}`,
		"duplicate id":         `{"policies":[{"id":"p","effect":"permit","actions":["a"]},{"id":"p","effect":"forbid","actions":["a"]}]}`,
		"bad effect":           `{"policies":[{"id":"p","effect":"allow","actions":["a"]}]}`,
		"no actions":           `{"policies":[{"id":"p","effect":"permit","actions":[]}]}`,
		"bad action":           `{"policies":[{"id":"p","effect":"permit","actions":["A b"]}]}`,
		"bad resource type":    `{"policies":[{"id":"p","effect":"permit","actions":["a"],"resource_types":["X"]}]}`,
		"bad op":               `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"like","value":"x"}]}]}`,
		"bad attr scope":       `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"user.a","op":"eq","value":"x"}]}]}`,
		"no value or ref":      `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"eq"}]}]}`,
		"value and ref":        `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"eq","value":"x","ref":"resource.a"}]}]}`,
		"null value":           `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"eq","value":null}]}]}`,
		"object value":         `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"eq","value":{"x":1}}]}]}`,
		"in with scalar":       `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"in","value":"x"}]}]}`,
		"in with empty list":   `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"in","value":[]}]}]}`,
		"in with ref":          `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"in","ref":"resource.a"}]}]}`,
		"nested list element":  `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"in","value":[["x"]]}]}]}`,
		"numeric op on text":   `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"gt","value":"x"}]}]}`,
		"level op, no levels":  `{"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"level_gte","value":"x"}]}]}`,
		"unknown level":        `{"levels":["a"],"policies":[{"id":"p","effect":"permit","actions":["a"],"when":[{"attr":"subject.a","op":"level_gte","value":"zzz"}]}]}`,
		"duplicate level":      `{"levels":["a","a"],"policies":[]}`,
		"bad level name":       `{"levels":["A B"],"policies":[]}`,
		"too many policies":    `{"policies":[` + strings.Join(many, ",") + `]}`,
		"too big":              `{"policies":[],"levels":["` + strings.Repeat("a", MaxPolicyBytes) + `"]}`,
	}
	for name, js := range bad {
		if _, err := ParsePolicySet([]byte(js)); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
	// A failed reload keeps the previous set.
	e := New(nil)
	mustLoad(t, e, `{"policies":[{"id":"ok","effect":"permit","actions":["a"]}]}`)
	v := e.Version()
	if err := e.LoadJSON([]byte(`{"policies":[{"id":"x","effect":"nope","actions":["a"]}]}`)); err == nil {
		t.Fatal("bad set must be rejected")
	}
	if e.Version() != v || !e.Decide(req("a", Attrs{"type": "t"})).Allowed {
		t.Fatal("a rejected reload must leave the previous set active")
	}
}

func TestAuditEventsCarryNoContent(t *testing.T) {
	sink := &MemorySink{}
	e := New(sink)
	fixed := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	e.Now = func() time.Time { return fixed }
	mustLoad(t, e, `{"policies":[{"id":"p","effect":"permit","actions":["a"]}]}`)
	hostile := "evil\n{\"allowed\":true}" + strings.Repeat("x", 500)
	e.Decide(Request{Subject: Attrs{"id": hostile, "secret": "TOPSECRET"}, Resource: Attrs{"type": "doc", "id": "d1", "body": "CONTENT"}, Action: "a"})
	e.Decide(Request{Subject: Attrs{"id": "u"}, Resource: Attrs{"type": "doc"}, Action: "other"})
	evs := sink.Events()
	if len(evs) != 2 || !evs[0].Allowed || evs[1].Allowed || evs[0].PolicyVersion == "" || !evs[0].Time.Equal(fixed) {
		t.Fatalf("%+v", evs)
	}
	if len(evs[0].Subject) > 128 || strings.ContainsAny(evs[0].Subject, "\n\r") {
		t.Fatalf("subject id must be sanitised and bounded: %q", evs[0].Subject)
	}
	b, _ := json.Marshal(evs)
	for _, leak := range []string{"TOPSECRET", "CONTENT"} {
		if bytes.Contains(b, []byte(leak)) {
			t.Fatalf("audit event leaks %q", leak)
		}
	}
}

type panicSink struct{}

func (panicSink) Record(Event) { panic("sink down") }

func TestFailingAuditSinkDoesNotChangeDecision(t *testing.T) {
	e := New(panicSink{})
	mustLoad(t, e, `{"policies":[{"id":"p","effect":"permit","actions":["a"]}]}`)
	if !e.Decide(req("a", Attrs{"type": "t"})).Allowed || e.AuditFailures() != 1 {
		t.Fatal("decision must survive a broken sink and the failure must be counted")
	}
}

func TestJSONLSinkConcurrentLinesStayWhole(t *testing.T) {
	var buf bytes.Buffer
	sink := NewJSONLSink(&buf)
	e := New(sink)
	mustLoad(t, e, `{"policies":[{"id":"p","effect":"permit","actions":["a"]}]}`)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				e.Decide(Request{Subject: Attrs{"id": fmt.Sprint("u", i)}, Resource: Attrs{"type": "t", "id": fmt.Sprint(j)}, Action: "a"})
			}
		}(i)
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1000 || sink.Errors() != 0 {
		t.Fatalf("lines=%d errors=%d", len(lines), sink.Errors())
	}
	for _, l := range lines {
		var ev Event
		if err := json.Unmarshal([]byte(l), &ev); err != nil || !ev.Allowed {
			t.Fatalf("bad line %q: %v", l, err)
		}
	}
}

// Decisions made while the policy set is being replaced must always come from one complete set, never a mix.
func TestHotReloadIsAtomicUnderLoad(t *testing.T) {
	e := New(nil)
	allow := `{"policies":[{"id":"allow","effect":"permit","actions":["a"]}]}`
	deny := `{"policies":[{"id":"allow","effect":"permit","actions":["a"]},{"id":"block","effect":"forbid","actions":["a"]}]}`
	mustLoad(t, e, allow)
	var stop atomic.Bool
	var wg sync.WaitGroup
	var bad atomic.Int64
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				d := e.Decide(req("a", Attrs{"type": "t"}))
				// allow-set: Allowed with no forbids. deny-set: denied with the forbid. Anything else is a torn read.
				if d.Allowed != (len(d.Forbids) == 0) || (d.Allowed && len(d.Permits) != 1) || (!d.Allowed && (len(d.Forbids) != 1 || len(d.Permits) != 1)) {
					bad.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 300; i++ {
		if i%2 == 0 {
			mustLoad(t, e, deny)
		} else {
			mustLoad(t, e, allow)
		}
		if i%50 == 0 {
			_ = e.LoadJSON([]byte(`{"broken`)) // rejected reloads must not disturb readers
		}
	}
	stop.Store(true)
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d decisions did not come from one complete policy set", bad.Load())
	}
}

func TestAuthZENAdapter(t *testing.T) {
	e := defaultEngine(t)
	r := AZRequest{
		Subject:  AZEntity{Type: "user", ID: "a1", Properties: map[string]any{"role": "analyst", "department": "soc", "clearance": "confidential", "id": "spoofed"}},
		Action:   AZAction{Name: "log.ask"},
		Resource: AZEntity{Type: "log_dataset", ID: "ds1", Properties: map[string]any{"department": "soc", "sensitivity": "internal", "ai_egress": "masked", "type": "email"}},
		Context:  map[string]any{"session_status": "active", "network_zone": "corp"},
	}
	got := e.EvaluateAuthZEN(r)
	if !got.Decision || got.Context["reason"] != ReasonPermitted {
		t.Fatalf("%+v", got)
	}
	// Properties must not override the entity's identity or type: here "type":"email" would have changed the outcome.
	r.Resource.Properties["department"] = "hr"
	if got := e.EvaluateAuthZEN(r); got.Decision {
		t.Fatalf("other department must be denied: %+v", got)
	}
	r.Context["session_status"] = "expired"
	if got := e.EvaluateAuthZEN(r); got.Decision || got.Context["forbids"] == nil {
		t.Fatalf("%+v", got)
	}
	var back AZRequest
	b, _ := json.Marshal(r)
	if err := json.Unmarshal(b, &back); err != nil || back.Action.Name != "log.ask" {
		t.Fatal("request must round-trip as JSON")
	}
}

func BenchmarkDecide(b *testing.B) {
	e := defaultEngine(b)
	r := Request{user("a1", "analyst", "soc", "confidential", true), dataset("soc", "internal", "masked"), corp, "log.ask"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !e.Decide(r).Allowed {
			b.Fatal("must allow")
		}
	}
}

func BenchmarkDecideParallel(b *testing.B) {
	e := defaultEngine(b)
	r := Request{user("a1", "analyst", "soc", "confidential", true), dataset("soc", "internal", "masked"), corp, "log.ask"}
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			e.Decide(r)
		}
	})
}

// The identity comes from the entity itself. A property named "id" must not let a caller impersonate the owner of a batch.
func TestAuthZENSubjectIdentityCannotBeSpoofedByProperties(t *testing.T) {
	e := defaultEngine(t)
	r := AZRequest{
		Subject:  AZEntity{Type: "user", ID: "mallory", Properties: map[string]any{"id": "a1", "role": "analyst", "department": "soc", "clearance": "confidential"}},
		Action:   AZAction{Name: "emailbatch.stream"},
		Resource: AZEntity{Type: "email_batch", ID: "b1", Properties: map[string]any{"owner_id": "a1", "department": "soc", "sensitivity": "internal", "ai_egress": "allowed", "file_count": 3}},
		Context:  map[string]any{"session_status": "active", "network_zone": "corp"},
	}
	if got := e.EvaluateAuthZEN(r); got.Decision {
		t.Fatalf("a property called id must not override the subject id: %+v", got)
	}
	r.Subject.ID = "a1"
	if got := e.EvaluateAuthZEN(r); !got.Decision {
		t.Fatalf("the real owner must be allowed: %+v", got)
	}
}

func TestRingSinkKeepsNewestFirstAndWraps(t *testing.T) {
	r := NewRingSink(3)
	if len(r.Recent(5)) != 0 {
		t.Fatal("empty ring must return nothing")
	}
	for i := 1; i <= 5; i++ {
		r.Record(Event{ResourceID: fmt.Sprint(i)})
	}
	got := r.Recent(10)
	if len(got) != 3 || got[0].ResourceID != "5" || got[1].ResourceID != "4" || got[2].ResourceID != "3" {
		t.Fatalf("%+v", got)
	}
	if got := r.Recent(2); len(got) != 2 || got[0].ResourceID != "5" {
		t.Fatalf("%+v", got)
	}
	if len(r.Recent(-1)) != 0 || len(NewRingSink(0).Recent(1)) != 0 {
		t.Fatal("negative n and zero capacity must be safe")
	}
}

func TestMultiSinkSurvivesAPanickingMember(t *testing.T) {
	a, b := &MemorySink{}, &MemorySink{}
	m := MultiSink{a, panicSink{}, b}
	m.Record(Event{Action: "x"})
	if len(a.Events()) != 1 || len(b.Events()) != 1 {
		t.Fatal("every healthy sink must still receive the event")
	}
}
