// Package engine executes a validated plan over ingested records, deterministically.
// Every step reports how many rows/groups went in and out, and every result keeps the
// exact original line numbers that support it.
package engine

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"securityplatform/internal/logs/ingest"
	"securityplatform/internal/logs/plan"
)

// Group is one result bucket (e.g. one IP) with the original line numbers that support it.
type Group struct {
	Key    string `json:"key"`
	Count  int    `json:"count"`
	Lines  []int  `json:"lines"`
	Detail string `json:"detail,omitempty"`
}

// StepTrace records what one step did.
type StepTrace struct {
	Index   int    `json:"index"`
	Op      string `json:"op"`
	Summary string `json:"summary"`
	In      int    `json:"in"`
	Out     int    `json:"out"`
	Kind    string `json:"kind"` // "rows" or "groups": what this step produced
	Micros  int64  `json:"micros"`
}

// Result is the final output plus a full trace.
type Result struct {
	Kind   string      `json:"kind"`   // "rows" or "groups"
	Total  int         `json:"total"`  // number of rows or groups
	Lines  []int       `json:"lines"`  // for kind=rows: original line numbers
	Groups []Group     `json:"groups"` // for kind=groups
	Trace  []StepTrace `json:"trace"`
}

// Run executes p over recs. p must already be validated (Run re-validates defensively).
// recs may be in any order; the engine never relies on file order for time logic.
func Run(ctx context.Context, recs []ingest.Record, p *plan.Plan) (*Result, error) {
	if err := plan.Validate(p); err != nil {
		return nil, err
	}
	rows := make([]int, len(recs)) // indices into recs
	for i := range rows {
		rows[i] = i
	}
	var groups []Group
	state := "rows"
	res := &Result{}

	for i, s := range p.Steps {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start := time.Now()
		in := len(rows)
		if state == "groups" {
			in = len(groups)
		}
		switch s.Op {
		case plan.OpFilter:
			m, err := compile(s.Conds)
			if err != nil {
				return nil, fmt.Errorf("step %d: %w", i+1, err)
			}
			out := rows[:0:0]
			for n, ri := range rows {
				if n&0x3fff == 0 {
					if err := ctx.Err(); err != nil {
						return nil, err
					}
				}
				if m(&recs[ri]) {
					out = append(out, ri)
				}
			}
			rows = out
		case plan.OpGroupCount:
			groups = groupBy(recs, rows, s.GroupBy)
			state = "groups"
		case plan.OpThreshold:
			out := groups[:0:0]
			for _, g := range groups {
				if g.Count >= s.Min && (s.Max == 0 || g.Count <= s.Max) {
					out = append(out, g)
				}
			}
			groups = out
		case plan.OpSequence:
			g, err := sequence(ctx, recs, rows, s)
			if err != nil {
				return nil, fmt.Errorf("step %d: %w", i+1, err)
			}
			groups, state = g, "groups"
		case plan.OpSortLimit:
			if state == "groups" {
				sortGroups(groups, s.SortBy, s.Desc)
				if len(groups) > s.Limit {
					groups = groups[:s.Limit]
				}
			} else {
				sort.SliceStable(rows, func(a, b int) bool {
					ra, rb := &recs[rows[a]], &recs[rows[b]]
					if s.Desc {
						return before(rb, ra)
					}
					return before(ra, rb)
				})
				if len(rows) > s.Limit {
					rows = rows[:s.Limit]
				}
			}
		}
		out := len(rows)
		if state == "groups" {
			out = len(groups)
		}
		res.Trace = append(res.Trace, StepTrace{
			Index: i + 1, Op: s.Op, Summary: plan.Describe(s), In: in, Out: out, Kind: state,
			Micros: time.Since(start).Microseconds(),
		})
	}

	res.Kind = state
	if state == "rows" {
		res.Total = len(rows)
		res.Lines = make([]int, len(rows))
		for i, ri := range rows {
			res.Lines[i] = recs[ri].Line
		}
		sort.Ints(res.Lines)
	} else {
		res.Total = len(groups)
		res.Groups = groups
		if res.Groups == nil {
			res.Groups = []Group{}
		}
	}
	return res, nil
}

// before orders records by (time, original line): a total order that is stable under ties.
func before(a, b *ingest.Record) bool {
	if !a.TS.Equal(b.TS) {
		return a.TS.Before(b.TS)
	}
	return a.Line < b.Line
}

func sortGroups(g []Group, by string, desc bool) {
	sort.SliceStable(g, func(i, j int) bool {
		if by == "key" {
			c := strings.Compare(g[i].Key, g[j].Key)
			if desc {
				return c > 0
			}
			return c < 0
		}
		if g[i].Count != g[j].Count {
			if desc {
				return g[i].Count > g[j].Count
			}
			return g[i].Count < g[j].Count
		}
		return g[i].Key < g[j].Key // deterministic tie-break: key ascending
	})
}

func fieldValue(r *ingest.Record, field string) string {
	switch field {
	case "ip":
		return r.IP
	case "user":
		return r.User
	case "event":
		return r.Event
	case "method":
		return r.Method
	case "path":
		return r.Path
	case "status":
		return strconv.Itoa(r.Status)
	case "message":
		return r.Message
	}
	return ""
}

func groupBy(recs []ingest.Record, rows []int, field string) []Group {
	idx := map[string]int{}
	var out []Group
	for _, ri := range rows {
		k := fieldValue(&recs[ri], field)
		gi, ok := idx[k]
		if !ok {
			gi = len(out)
			idx[k] = gi
			out = append(out, Group{Key: k})
		}
		out[gi].Count++
		out[gi].Lines = append(out[gi].Lines, recs[ri].Line)
	}
	for i := range out {
		sort.Ints(out[i].Lines)
	}
	sortGroups(out, "count", true)
	return out
}

// matcher tests one record.
type matcher func(*ingest.Record) bool

func compile(cs []plan.Cond) (matcher, error) {
	ms := make([]matcher, 0, len(cs))
	for _, c := range cs {
		m, err := compileCond(c)
		if err != nil {
			return nil, err
		}
		ms = append(ms, m)
	}
	return func(r *ingest.Record) bool {
		for _, m := range ms {
			if !m(r) {
				return false
			}
		}
		return true
	}, nil
}

func compileCond(c plan.Cond) (matcher, error) {
	vals := c.Values
	if c.Op != "in" {
		vals = []string{c.Value}
	}
	switch c.Field {
	case "status":
		nums := make([]int, len(vals))
		for i, v := range vals {
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, fmt.Errorf("bad status value %q", v)
			}
			nums[i] = n
		}
		return func(r *ingest.Record) bool {
			s := r.Status
			switch c.Op {
			case "eq":
				return s == nums[0]
			case "ne":
				return s != nums[0]
			case "gt":
				return s > nums[0]
			case "gte":
				return s >= nums[0]
			case "lt":
				return s < nums[0]
			case "lte":
				return s <= nums[0]
			case "in":
				for _, n := range nums {
					if s == n {
						return true
					}
				}
			}
			return false
		}, nil
	case "ts":
		t, err := time.Parse(time.RFC3339, vals[0])
		if err != nil {
			return nil, fmt.Errorf("bad ts value %q", vals[0])
		}
		return func(r *ingest.Record) bool {
			switch c.Op {
			case "eq":
				return r.TS.Equal(t)
			case "gt":
				return r.TS.After(t)
			case "gte":
				return !r.TS.Before(t)
			case "lt":
				return r.TS.Before(t)
			case "lte":
				return !r.TS.After(t)
			}
			return false
		}, nil
	}

	field := c.Field
	switch c.Op {
	case "regex":
		re, err := regexp.Compile(vals[0])
		if err != nil {
			return nil, err
		}
		return func(r *ingest.Record) bool { return re.MatchString(fieldValue(r, field)) }, nil
	case "cidr":
		pf, err := netip.ParsePrefix(vals[0])
		if err != nil {
			return nil, err
		}
		return func(r *ingest.Record) bool {
			a, err := netip.ParseAddr(r.IP)
			return err == nil && pf.Contains(a)
		}, nil
	}
	lower := make([]string, len(vals))
	for i, v := range vals {
		lower[i] = strings.ToLower(v)
	}
	return func(r *ingest.Record) bool {
		v := strings.ToLower(fieldValue(r, field))
		switch c.Op {
		case "eq":
			return v == lower[0]
		case "ne":
			return v != lower[0]
		case "contains":
			return strings.Contains(v, lower[0])
		case "prefix":
			return strings.HasPrefix(v, lower[0])
		case "suffix":
			return strings.HasSuffix(v, lower[0])
		case "in":
			for _, x := range lower {
				if v == x {
					return true
				}
			}
		}
		return false
	}, nil
}

// sequence finds, per key, every "then" row that is preceded by at least first.min_count
// "first" rows of the same key within the preceding window (inclusive), using a two-pointer
// sweep over time-ordered lists: O(n log n).
//
// A "first" row precedes a "then" row if (ts, line) is strictly smaller. Result.Count is the
// number of first-stage rows in the window of the earliest qualifying "then" row; Lines holds
// those rows plus every qualifying "then" row.
func sequence(ctx context.Context, recs []ingest.Record, rows []int, s plan.Step) ([]Group, error) {
	mFirst, err := compile(s.First.Conds)
	if err != nil {
		return nil, err
	}
	mThen, err := compile(s.Then.Conds)
	if err != nil {
		return nil, err
	}
	window := time.Duration(s.WithinMinutes) * time.Minute
	type lists struct{ a, b []int }
	byKey := map[string]*lists{}
	var keys []string
	for n, ri := range rows {
		if n&0x3fff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		r := &recs[ri]
		isA, isB := mFirst(r), mThen(r)
		if !isA && !isB {
			continue
		}
		k := fieldValue(r, s.Key)
		l := byKey[k]
		if l == nil {
			l = &lists{}
			byKey[k] = l
			keys = append(keys, k)
		}
		if isA {
			l.a = append(l.a, ri)
		}
		if isB {
			l.b = append(l.b, ri)
		}
	}

	var out []Group
	for _, k := range keys {
		l := byKey[k]
		if len(l.a) < s.First.MinCount || len(l.b) == 0 {
			continue
		}
		sort.Slice(l.a, func(i, j int) bool { return before(&recs[l.a[i]], &recs[l.a[j]]) })
		sort.Slice(l.b, func(i, j int) bool { return before(&recs[l.b[i]], &recs[l.b[j]]) })

		lo, hi := 0, 0 // window over l.a: [lo, hi)
		var thenLines []int
		var firstWin []int
		var firstThen *ingest.Record
		for _, bi := range l.b {
			b := &recs[bi]
			for hi < len(l.a) && before(&recs[l.a[hi]], b) {
				hi++
			}
			for lo < hi && b.TS.Sub(recs[l.a[lo]].TS) > window {
				lo++
			}
			if hi-lo >= s.First.MinCount {
				thenLines = append(thenLines, b.Line)
				if firstThen == nil {
					firstThen = b
					for _, ai := range l.a[lo:hi] {
						firstWin = append(firstWin, recs[ai].Line)
					}
				}
			}
		}
		if firstThen == nil {
			continue
		}
		lines := append(append([]int{}, firstWin...), thenLines...)
		sort.Ints(lines)
		lines = dedupe(lines)
		out = append(out, Group{
			Key: k, Count: len(firstWin), Lines: lines,
			Detail: fmt.Sprintf("%d first-stage rows then row at line %d (%s); %d qualifying follow-up row(s)",
				len(firstWin), firstThen.Line, firstThen.TS.Format(time.RFC3339), len(thenLines)),
		})
	}
	sortGroups(out, "count", true)
	return out, nil
}

func dedupe(s []int) []int {
	if len(s) < 2 {
		return s
	}
	w := 1
	for i := 1; i < len(s); i++ {
		if s[i] != s[i-1] {
			s[w] = s[i]
			w++
		}
	}
	return s[:w]
}
