package engine

import (
	"bytes"
	"context"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"securityplatform/internal/logs/gen"
	"securityplatform/internal/logs/ingest"
	"securityplatform/internal/logs/plan"
)

var (
	fzOnce sync.Once
	fzRecs []ingest.Record
)

func fuzzRecords() []ingest.Record {
	fzOnce.Do(func() {
		var buf bytes.Buffer
		gen.Generate(&buf, gen.Options{Rows: 3000, Seed: 11})
		r, _ := ingest.Parse(&buf, ingest.Options{})
		fzRecs = r.Records
	})
	return fzRecs
}

// FuzzRunPlan: any plan the validator accepts must execute without error or panic, deterministically,
// and produce an internally consistent result. This pins the validator/engine contract.
func FuzzRunPlan(f *testing.F) {
	f.Add(seqPlan(2, 30))
	f.Add(`{"steps":[{"op":"filter","conds":[{"field":"message","op":"regex","value":"^(?i)ignore.*"}]},{"op":"group_count","group_by":"user"},{"op":"sort_limit","sort_by":"key","limit":3}]}`)
	f.Add(`{"steps":[{"op":"filter","conds":[{"field":"ts","op":"gte","value":"2026-03-05T00:00:00Z"},{"field":"ip","op":"cidr","value":"10.0.0.0/8"}]},{"op":"sort_limit","sort_by":"ts","desc":true,"limit":50}]}`)
	f.Add(`{"steps":[{"op":"group_count","group_by":"status"},{"op":"threshold","min":1}]}`)
	f.Fuzz(func(t *testing.T, in string) {
		p, err := plan.Decode(strings.NewReader(in))
		if err != nil {
			return
		}
		recs := fuzzRecords()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		a, err := Run(ctx, recs, p)
		if err != nil {
			t.Fatalf("validated plan failed to run: %v\n%s", err, in)
		}
		b, _ := Run(ctx, recs, p)
		if a.Total != b.Total || a.Kind != b.Kind {
			t.Fatal("non-deterministic")
		}
		if len(a.Trace) != len(p.Steps) {
			t.Fatalf("trace length %d != steps %d", len(a.Trace), len(p.Steps))
		}
		switch a.Kind {
		case "rows":
			if a.Total != len(a.Lines) || !sort.IntsAreSorted(a.Lines) {
				t.Fatal("inconsistent rows result")
			}
		case "groups":
			if a.Total != len(a.Groups) {
				t.Fatal("inconsistent groups result")
			}
			for _, g := range a.Groups {
				if len(g.Lines) == 0 || !sort.IntsAreSorted(g.Lines) {
					t.Fatalf("group without sorted evidence: %+v", g)
				}
			}
		default:
			t.Fatalf("bad kind %q", a.Kind)
		}
	})
}
