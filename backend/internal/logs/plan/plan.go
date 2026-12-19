// Package plan defines the query-plan DSL that the AI produces and the analyst can edit,
// plus strict decoding and validation. Nothing here ever sees log data.
package plan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Step operations.
const (
	OpFilter     = "filter"
	OpGroupCount = "group_count"
	OpThreshold  = "threshold"
	OpSequence   = "sequence"
	OpSortLimit  = "sort_limit"
)

// Limits protect the engine from oversized or hostile plans.
const (
	MaxPlanBytes    = 64 << 10
	MaxSteps        = 10
	MaxConds        = 20
	MaxValues       = 100
	MaxValueLen     = 256
	MaxRegexLen     = 200
	MaxWithinMin    = 7 * 24 * 60
	MaxCount        = 1_000_000
	MaxResultLimit  = 10_000
	MaxQuestionSize = 2000
)

// Fields are the only columns a plan may reference.
var Fields = []string{"ts", "ip", "user", "event", "method", "path", "status", "message"}

// GroupFields are the fields usable as grouping/sequence keys.
var GroupFields = []string{"ip", "user", "event", "method", "path", "status"}

var stringOps = []string{"eq", "ne", "contains", "prefix", "suffix", "in", "regex"}
var numOps = []string{"eq", "ne", "gt", "gte", "lt", "lte", "in"}
var tsOps = []string{"eq", "gt", "gte", "lt", "lte"}
var ipOps = append(append([]string{}, stringOps...), "cidr")

// Cond is one comparison on a record field. Multiple conds in a list are ANDed.
// String comparisons are case-insensitive; regex patterns are matched exactly as written (RE2).
type Cond struct {
	Field  string   `json:"field"`
	Op     string   `json:"op"`
	Value  string   `json:"value,omitempty"`
	Values []string `json:"values,omitempty"`
}

// Stage is one side of a sequence: records matching Conds. MinCount applies to the first stage.
type Stage struct {
	Conds    []Cond `json:"conds"`
	MinCount int    `json:"min_count,omitempty"`
}

// Step is one operation in the pipeline.
type Step struct {
	Op    string `json:"op"`
	Label string `json:"label,omitempty"`

	Conds []Cond `json:"conds,omitempty"` // filter

	GroupBy string `json:"group_by,omitempty"` // group_count

	Min int `json:"min,omitempty"` // threshold: keep groups with count >= Min
	Max int `json:"max,omitempty"` // threshold: optional upper bound (0 = none)

	Key           string `json:"key,omitempty"`            // sequence: grouping field
	First         *Stage `json:"first,omitempty"`          // sequence: needs >= MinCount of these...
	Then          *Stage `json:"then,omitempty"`           // ...followed by one of these
	WithinMinutes int    `json:"within_minutes,omitempty"` // ...no more than this many minutes later

	SortBy string `json:"sort_by,omitempty"` // sort_limit: count|key|ts
	Desc   bool   `json:"desc,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// Plan is an ordered pipeline of steps.
type Plan struct {
	Question string `json:"question,omitempty"`
	Steps    []Step `json:"steps"`
}

// Decode strictly decodes a plan: unknown fields, trailing data and oversized input are rejected.
func Decode(r io.Reader) (*Plan, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxPlanBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxPlanBytes {
		return nil, fmt.Errorf("plan larger than %d bytes", MaxPlanBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Plan
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("invalid plan JSON: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("invalid plan JSON: trailing data")
	}
	if err := Validate(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

func in(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Validate checks structure, whitelists, types and limits, and simulates data flow
// (rows vs groups) so an invalid pipeline is rejected before it ever runs.
func Validate(p *Plan) error {
	if p == nil {
		return fmt.Errorf("nil plan")
	}
	if len(p.Question) > MaxQuestionSize {
		return fmt.Errorf("question too long")
	}
	if len(p.Steps) == 0 {
		return fmt.Errorf("plan has no steps")
	}
	if len(p.Steps) > MaxSteps {
		return fmt.Errorf("too many steps (max %d)", MaxSteps)
	}
	state := "rows" // what the previous step produced
	for i := range p.Steps {
		s := &p.Steps[i]
		at := func(format string, a ...any) error {
			return fmt.Errorf("step %d (%s): %s", i+1, s.Op, fmt.Sprintf(format, a...))
		}
		if len(s.Label) > MaxValueLen {
			return at("label too long")
		}
		switch s.Op {
		case OpFilter:
			if state != "rows" {
				return at("filter needs rows but the previous step produced groups")
			}
			if len(s.Conds) == 0 {
				return at("needs at least one condition")
			}
			if err := validateConds(s.Conds); err != nil {
				return at("%v", err)
			}
		case OpGroupCount:
			if state != "rows" {
				return at("group_count needs rows but the previous step produced groups")
			}
			if !in(GroupFields, s.GroupBy) {
				return at("group_by must be one of %v", GroupFields)
			}
			state = "groups"
		case OpThreshold:
			if state != "groups" {
				return at("threshold needs groups (add group_count or sequence first)")
			}
			if s.Min < 1 || s.Min > MaxCount {
				return at("min must be between 1 and %d", MaxCount)
			}
			if s.Max != 0 && (s.Max < s.Min || s.Max > MaxCount) {
				return at("max must be 0 (none) or between min and %d", MaxCount)
			}
		case OpSequence:
			if state != "rows" {
				return at("sequence needs rows but the previous step produced groups")
			}
			if !in(GroupFields, s.Key) {
				return at("key must be one of %v", GroupFields)
			}
			if s.First == nil || s.Then == nil {
				return at("needs both first and then")
			}
			if s.First.MinCount < 1 || s.First.MinCount > MaxCount {
				return at("first.min_count must be between 1 and %d", MaxCount)
			}
			if s.WithinMinutes < 1 || s.WithinMinutes > MaxWithinMin {
				return at("within_minutes must be between 1 and %d", MaxWithinMin)
			}
			if len(s.First.Conds) == 0 || len(s.Then.Conds) == 0 {
				return at("first and then each need at least one condition")
			}
			if err := validateConds(s.First.Conds); err != nil {
				return at("first: %v", err)
			}
			if err := validateConds(s.Then.Conds); err != nil {
				return at("then: %v", err)
			}
			state = "groups"
		case OpSortLimit:
			if s.Limit < 1 || s.Limit > MaxResultLimit {
				return at("limit must be between 1 and %d", MaxResultLimit)
			}
			switch {
			case state == "groups" && (s.SortBy == "count" || s.SortBy == "key"):
			case state == "rows" && s.SortBy == "ts":
			default:
				return at("sort_by %q is not valid for %s (groups: count|key, rows: ts)", s.SortBy, state)
			}
		default:
			return at("unknown op")
		}
	}
	return nil
}

func validateConds(cs []Cond) error {
	if len(cs) > MaxConds {
		return fmt.Errorf("too many conditions (max %d)", MaxConds)
	}
	for i, c := range cs {
		if !in(Fields, c.Field) {
			return fmt.Errorf("condition %d: unknown field %q", i+1, c.Field)
		}
		var ops []string
		switch c.Field {
		case "status":
			ops = numOps
		case "ts":
			ops = tsOps
		case "ip":
			ops = ipOps
		default:
			ops = stringOps
		}
		if !in(ops, c.Op) {
			return fmt.Errorf("condition %d: op %q not allowed on %s (allowed: %v)", i+1, c.Op, c.Field, ops)
		}
		if len(c.Values) > MaxValues {
			return fmt.Errorf("condition %d: too many values", i+1)
		}
		vals := c.Values
		if c.Op != "in" {
			if c.Value == "" {
				return fmt.Errorf("condition %d: value required", i+1)
			}
			if len(c.Values) != 0 {
				return fmt.Errorf("condition %d: values only allowed with op in", i+1)
			}
			vals = []string{c.Value}
		} else {
			if len(c.Values) == 0 {
				return fmt.Errorf("condition %d: values required for in", i+1)
			}
			if c.Value != "" {
				return fmt.Errorf("condition %d: use values (not value) with in", i+1)
			}
		}
		for _, v := range vals {
			if len(v) > MaxValueLen {
				return fmt.Errorf("condition %d: value too long", i+1)
			}
			if err := checkValue(c, v); err != nil {
				return fmt.Errorf("condition %d: %v", i+1, err)
			}
		}
	}
	return nil
}

func checkValue(c Cond, v string) error {
	switch {
	case c.Field == "status":
		if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 999 {
			return fmt.Errorf("status value %q must be an integer 0-999", v)
		}
	case c.Field == "ts":
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return fmt.Errorf("ts value %q must be RFC3339", v)
		}
	case c.Op == "cidr":
		if _, err := netip.ParsePrefix(v); err != nil {
			return fmt.Errorf("invalid CIDR %q", v)
		}
	case c.Op == "regex":
		if len(v) > MaxRegexLen {
			return fmt.Errorf("regex longer than %d", MaxRegexLen)
		}
		if _, err := regexp.Compile(v); err != nil { // RE2: linear time, no backtracking
			return fmt.Errorf("invalid regex: %v", err)
		}
	}
	return nil
}

// Describe renders a step as one human-readable line (shown in the UI).
func Describe(s Step) string {
	conds := func(cs []Cond) string {
		parts := make([]string, len(cs))
		for i, c := range cs {
			if c.Op == "in" {
				parts[i] = fmt.Sprintf("%s in [%s]", c.Field, strings.Join(c.Values, ", "))
			} else {
				parts[i] = fmt.Sprintf("%s %s %q", c.Field, c.Op, c.Value)
			}
		}
		return strings.Join(parts, " AND ")
	}
	switch s.Op {
	case OpFilter:
		return "keep rows where " + conds(s.Conds)
	case OpGroupCount:
		return "group rows by " + s.GroupBy + " and count"
	case OpThreshold:
		if s.Max > 0 {
			return fmt.Sprintf("keep groups with %d <= count <= %d", s.Min, s.Max)
		}
		return fmt.Sprintf("keep groups with count >= %d", s.Min)
	case OpSequence:
		if s.First == nil || s.Then == nil {
			return "sequence (incomplete)"
		}
		return fmt.Sprintf("per %s: at least %d rows where [%s], followed by a row where [%s], within %d min",
			s.Key, s.First.MinCount, conds(s.First.Conds), conds(s.Then.Conds), s.WithinMinutes)
	case OpSortLimit:
		dir := "ascending"
		if s.Desc {
			dir = "descending"
		}
		return fmt.Sprintf("sort by %s %s, keep first %d", s.SortBy, dir, s.Limit)
	}
	return "unknown step"
}
