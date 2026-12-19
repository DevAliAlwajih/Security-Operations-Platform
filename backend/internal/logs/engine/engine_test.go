package engine

import (
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"securityplatform/internal/logs/gen"
	"securityplatform/internal/logs/ingest"
	"securityplatform/internal/logs/plan"
)

func mustPlan(t *testing.T, js string) *plan.Plan {
	t.Helper()
	p, err := plan.Decode(strings.NewReader(js))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func seqPlan(minCount, within int) string {
	return fmt.Sprintf(`{"steps":[{"op":"sequence","key":"ip",
	 "first":{"conds":[{"field":"event","op":"eq","value":"login_failed"}],"min_count":%d},
	 "then":{"conds":[{"field":"path","op":"prefix","value":"/admin"}]},"within_minutes":%d}]}`, minCount, within)
}

func load(t *testing.T, n int, seed int64) ([]ingest.Record, gen.Truth) {
	t.Helper()
	var buf bytes.Buffer
	truth, err := gen.Generate(&buf, gen.Options{Rows: n, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	r, err := ingest.Parse(&buf, ingest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r.Records, truth
}

func keys(gs []Group) []string {
	var k []string
	for _, g := range gs {
		k = append(k, g.Key)
	}
	sort.Strings(k)
	return k
}

// The headline question: IPs with 5+ failed logins and then an admin hit within 10 minutes.
func TestSequenceMatchesGroundTruthOn50k(t *testing.T) {
	recs, truth := load(t, 50000, 42)
	res, err := Run(context.Background(), recs, mustPlan(t, seqPlan(5, 10)))
	if err != nil {
		t.Fatal(err)
	}
	want := append([]string{}, truth.Attackers...)
	sort.Strings(want)
	if got := keys(res.Groups); !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	for _, g := range res.Groups {
		if g.Count < 5 || len(g.Lines) < 6 || !sort.IntsAreSorted(g.Lines) {
			t.Fatalf("bad evidence for %s: %+v", g.Key, g)
		}
		byLine := map[int]ingest.Record{}
		for _, r := range recs {
			byLine[r.Line] = r
		}
		for _, l := range g.Lines { // every evidence line really belongs to this key
			if byLine[l].IP != g.Key {
				t.Fatalf("line %d is %s, not %s", l, byLine[l].IP, g.Key)
			}
		}
	}
	// Tweaking parameters changes the answer exactly as expected (no AI involved).
	res, _ = Run(context.Background(), recs, mustPlan(t, seqPlan(5, 60)))
	if len(res.Groups) <= len(truth.Attackers) {
		t.Fatalf("a 60 minute window must also catch the late-admin decoys, got %d", len(res.Groups))
	}
	res, _ = Run(context.Background(), recs, mustPlan(t, seqPlan(4, 10)))
	if len(res.Groups) != len(truth.Attackers)+5 {
		t.Fatalf("min 4 must add the 5 four-fail decoys, got %d", len(res.Groups))
	}
}

// Independent O(n^2) reference implementation on random data with many timestamp ties.
func bruteSequence(recs []ingest.Record, minCount int, window time.Duration) map[string][]int {
	isA := func(r ingest.Record) bool { return r.Event == "login_failed" }
	isB := func(r ingest.Record) bool { return strings.HasPrefix(strings.ToLower(r.Path), "/admin") }
	lt := func(a, b ingest.Record) bool {
		if !a.TS.Equal(b.TS) {
			return a.TS.Before(b.TS)
		}
		return a.Line < b.Line
	}
	out := map[string][]int{}
	for _, b := range recs {
		if !isB(b) {
			continue
		}
		var win []int
		for _, a := range recs {
			if a.IP == b.IP && isA(a) && lt(a, b) && b.TS.Sub(a.TS) <= window {
				win = append(win, a.Line)
			}
		}
		if len(win) >= minCount {
			out[b.IP] = append(out[b.IP], b.Line)
			if _, seen := out[b.IP+"#first"]; !seen {
				out[b.IP+"#first"] = nil
			}
		}
	}
	res := map[string][]int{}
	for k, v := range out {
		if !strings.HasSuffix(k, "#first") {
			res[k] = v
		}
	}
	return res
}

func TestSequenceMatchesBruteForce(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for iter := 0; iter < 300; iter++ {
		n := 20 + rng.Intn(120)
		recs := make([]ingest.Record, n)
		for i := range recs {
			ev, path := "request", "/home"
			switch rng.Intn(4) {
			case 0, 1:
				ev, path = "login_failed", "/login"
			case 2:
				path = "/Admin/users"
			}
			recs[i] = ingest.Record{Line: i + 1, TS: base.Add(time.Duration(rng.Intn(40)) * time.Minute),
				IP: fmt.Sprintf("10.0.0.%d", rng.Intn(3)), Event: ev, Path: path}
		}
		rng.Shuffle(len(recs), func(i, j int) { recs[i], recs[j] = recs[j], recs[i] }) // file order != time order
		mc, w := 1+rng.Intn(5), 1+rng.Intn(15)
		res, err := Run(context.Background(), recs, mustPlan(t, seqPlan(mc, w)))
		if err != nil {
			t.Fatal(err)
		}
		want := brute(recs, mc, time.Duration(w)*time.Minute)
		var got []string
		for _, g := range res.Groups {
			got = append(got, g.Key)
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("iter %d (min %d, %d min): engine %v, brute %v", iter, mc, w, got, want)
		}
	}
}

func brute(recs []ingest.Record, mc int, w time.Duration) []string {
	m := bruteSequence(recs, mc, w)
	var k []string
	for key := range m {
		k = append(k, key)
	}
	sort.Strings(k)
	return k
}

func TestSequenceBoundariesAreInclusiveAndOrdered(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	mk := func(line int, d time.Duration, ev, path string) ingest.Record {
		return ingest.Record{Line: line, TS: t0.Add(d), IP: "1.1.1.1", Event: ev, Path: path}
	}
	fails := func(start time.Duration, n int) []ingest.Record {
		var r []ingest.Record
		for i := 0; i < n; i++ {
			r = append(r, mk(i+1, start+time.Duration(i)*time.Second, "login_failed", "/login"))
		}
		return r
	}
	run := func(recs []ingest.Record) int {
		res, err := Run(context.Background(), recs, mustPlan(t, seqPlan(5, 10)))
		if err != nil {
			t.Fatal(err)
		}
		return len(res.Groups)
	}
	// oldest fail exactly 10 minutes before admin: still counts (inclusive)
	okRecs := append(fails(0, 5), mk(100, 10*time.Minute, "request", "/admin"))
	if run(okRecs) != 1 {
		t.Fatal("window edge must be inclusive")
	}
	// one second further: the oldest fail drops out, only 4 left
	lateRecs := append(fails(0, 5), mk(100, 10*time.Minute+time.Second, "request", "/admin"))
	if run(lateRecs) != 0 {
		t.Fatal("5th fail outside window must not match")
	}
	// admin before the fails: wrong order
	if run(append(fails(60, 5), mk(100, 0, "request", "/admin"))) != 0 {
		t.Fatal("admin before the fails must not match")
	}
	// same timestamp: ordering falls back to line number
	tie := append(fails(0, 5), mk(6, 4*time.Second, "request", "/admin")) // line 6 > line 5 (same ts as 5th fail)
	if run(tie) != 1 {
		t.Fatal("tie broken by line order")
	}
	tie = append(fails(0, 5), mk(0, 4*time.Second, "request", "/admin")) // line 0 < line 5
	if run(tie) != 0 {
		t.Fatal("admin line before the 5th fail at same ts must not count it")
	}
}

func TestOrderIndependence(t *testing.T) {
	recs, _ := load(t, 8000, 3)
	p := mustPlan(t, seqPlan(3, 15))
	a, _ := Run(context.Background(), recs, p)
	shuf := append([]ingest.Record{}, recs...)
	rand.New(rand.NewSource(9)).Shuffle(len(shuf), func(i, j int) { shuf[i], shuf[j] = shuf[j], shuf[i] })
	b, _ := Run(context.Background(), shuf, p)
	if !reflect.DeepEqual(a.Groups, b.Groups) {
		t.Fatal("result must not depend on input order")
	}
}

func TestFilterOps(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	recs := []ingest.Record{
		{Line: 1, TS: t0, IP: "10.1.2.3", User: "Alice", Event: "login_failed", Path: "/login", Status: 401, Message: "bad password"},
		{Line: 2, TS: t0.Add(time.Hour), IP: "192.168.0.9", User: "bob", Event: "request", Path: "/Admin/Users", Status: 200, Message: "ok"},
		{Line: 3, TS: t0.Add(2 * time.Hour), IP: "2001:db8::1", User: "carol", Event: "request", Path: "/api/x.json", Status: 500, Message: "boom"},
	}
	cases := []struct {
		name  string
		conds string
		want  []int
	}{
		{"eq ci", `{"field":"user","op":"eq","value":"alice"}`, []int{1}},
		{"ne", `{"field":"event","op":"ne","value":"request"}`, []int{1}},
		{"contains", `{"field":"message","op":"contains","value":"PASS"}`, []int{1}},
		{"prefix ci", `{"field":"path","op":"prefix","value":"/admin"}`, []int{2}},
		{"suffix", `{"field":"path","op":"suffix","value":".json"}`, []int{3}},
		{"in", `{"field":"user","op":"in","values":["bob","carol"]}`, []int{2, 3}},
		{"regex", `{"field":"path","op":"regex","value":"^/api/.+\\.json$"}`, []int{3}},
		{"cidr v4", `{"field":"ip","op":"cidr","value":"10.0.0.0/8"}`, []int{1}},
		{"cidr v6", `{"field":"ip","op":"cidr","value":"2001:db8::/32"}`, []int{3}},
		{"status gte", `{"field":"status","op":"gte","value":"400"}`, []int{1, 3}},
		{"status in", `{"field":"status","op":"in","values":["200","401"]}`, []int{1, 2}},
		{"ts gt", `{"field":"ts","op":"gt","value":"2026-01-01T00:30:00Z"}`, []int{2, 3}},
		{"ts lte", `{"field":"ts","op":"lte","value":"2026-01-01T01:00:00Z"}`, []int{1, 2}},
		{"and", `{"field":"status","op":"gte","value":"400"},{"field":"user","op":"eq","value":"carol"}`, []int{3}},
	}
	for _, c := range cases {
		res, err := Run(context.Background(), recs, mustPlan(t, `{"steps":[{"op":"filter","conds":[`+c.conds+`]}]}`))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if res.Kind != "rows" || !reflect.DeepEqual(res.Lines, c.want) {
			t.Errorf("%s: got %v want %v", c.name, res.Lines, c.want)
		}
	}
}

func TestGroupThresholdSortPipelineAndTrace(t *testing.T) {
	recs, _ := load(t, 20000, 5)
	p := mustPlan(t, `{"steps":[
	  {"op":"filter","conds":[{"field":"event","op":"eq","value":"login_failed"}]},
	  {"op":"group_count","group_by":"ip"},
	  {"op":"threshold","min":5},
	  {"op":"sort_limit","sort_by":"count","desc":true,"limit":3}]}`)
	res, err := Run(context.Background(), recs, p)
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != "groups" || len(res.Groups) != 3 || len(res.Trace) != 4 {
		t.Fatalf("%+v", res.Trace)
	}
	for i, g := range res.Groups {
		if g.Count != len(g.Lines) || g.Count < 5 || (i > 0 && g.Count > res.Groups[i-1].Count) {
			t.Fatalf("group %d: %+v", i, g)
		}
	}
	if res.Trace[0].In != len(recs) || res.Trace[0].Out < res.Trace[1].Out || res.Trace[3].Out != 3 {
		t.Fatalf("trace not consistent: %+v", res.Trace)
	}
	if res.Trace[0].Summary == "" || res.Trace[1].Kind != "groups" {
		t.Fatalf("trace metadata: %+v", res.Trace)
	}
	// deterministic across runs
	res2, _ := Run(context.Background(), recs, p)
	if !reflect.DeepEqual(res.Groups, res2.Groups) {
		t.Fatal("non-deterministic")
	}
}

func TestSortRowsAndKeyTies(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	recs := []ingest.Record{
		{Line: 3, TS: t0, IP: "b"}, {Line: 1, TS: t0.Add(time.Minute), IP: "a"}, {Line: 2, TS: t0, IP: "c"},
	}
	res, _ := Run(context.Background(), recs, mustPlan(t, `{"steps":[{"op":"sort_limit","sort_by":"ts","limit":2}]}`))
	if !reflect.DeepEqual(res.Lines, []int{2, 3}) { // earliest two (ts tie -> line 2 then 3), reported ascending
		t.Fatalf("%v", res.Lines)
	}
	res, _ = Run(context.Background(), recs, mustPlan(t, `{"steps":[{"op":"group_count","group_by":"ip"},{"op":"sort_limit","sort_by":"count","desc":true,"limit":10}]}`))
	if !reflect.DeepEqual(keys(res.Groups), []string{"a", "b", "c"}) || res.Groups[0].Key != "a" {
		t.Fatalf("ties must break by key ascending: %+v", res.Groups)
	}
}

func TestCancelledContextStopsRun(t *testing.T) {
	recs, _ := load(t, 2000, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, recs, mustPlan(t, seqPlan(5, 10))); err == nil {
		t.Fatal("expected context error")
	}
}

func TestRunRejectsInvalidPlan(t *testing.T) {
	if _, err := Run(context.Background(), nil, &plan.Plan{Steps: []plan.Step{{Op: "threshold", Min: 1}}}); err == nil {
		t.Fatal("engine must re-validate plans")
	}
	if _, err := Run(context.Background(), nil, &plan.Plan{}); err == nil {
		t.Fatal("empty plan must fail")
	}
}

func TestEmptyDatasetAndNoMatches(t *testing.T) {
	res, err := Run(context.Background(), nil, mustPlan(t, seqPlan(5, 10)))
	if err != nil || res.Total != 0 || res.Groups == nil {
		t.Fatalf("%v %+v", err, res)
	}
}

func BenchmarkSequence50k(b *testing.B) {
	var buf bytes.Buffer
	if _, err := gen.Generate(&buf, gen.Options{Rows: 50000, Seed: 42}); err != nil {
		b.Fatal(err)
	}
	r, _ := ingest.Parse(&buf, ingest.Options{})
	p, err := plan.Decode(strings.NewReader(seqPlan(5, 10)))
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Run(context.Background(), r.Records, p); err != nil {
			b.Fatal(err)
		}
	}
}

// Many goroutines run different plans over the SAME records: results must equal the serial run and the
// race detector must stay quiet (the engine never mutates shared data).
func TestConcurrentRunsShareRecordsSafely(t *testing.T) {
	recs, _ := load(t, 20000, 8)
	plans := []string{
		seqPlan(5, 10), seqPlan(3, 30),
		`{"steps":[{"op":"filter","conds":[{"field":"event","op":"eq","value":"login_failed"}]},{"op":"group_count","group_by":"ip"},{"op":"threshold","min":3},{"op":"sort_limit","sort_by":"count","desc":true,"limit":5}]}`,
		`{"steps":[{"op":"filter","conds":[{"field":"status","op":"gte","value":"400"}]},{"op":"sort_limit","sort_by":"ts","desc":true,"limit":100}]}`,
	}
	want := make([]*Result, len(plans))
	for i, p := range plans {
		want[i], _ = Run(context.Background(), recs, mustPlan(t, p))
	}
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			i := g % len(plans)
			got, err := Run(context.Background(), recs, mustPlan(t, plans[i]))
			if err != nil || got.Total != want[i].Total || !reflect.DeepEqual(got.Groups, want[i].Groups) || !reflect.DeepEqual(got.Lines, want[i].Lines) {
				t.Errorf("goroutine %d: result differs from serial run", g)
			}
		}(g)
	}
	wg.Wait()
}
