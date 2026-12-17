// Package abac is a small attribute-based access control engine.
//
// A Request carries subject, resource and environment attributes plus an action. Policies are data (JSON):
// each one permits or forbids a set of actions when all of its conditions hold. The engine is
//
//   - default deny: no applicable permit means deny;
//   - forbid-overrides: any applicable forbid wins over every permit;
//   - fail closed: a forbid policy that cannot be evaluated (missing or mistyped attribute) counts as applicable,
//     while a permit policy that cannot be evaluated simply does not apply.
//
// The operator set is fixed and deliberately small; policies are not a programming language.
package abac

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Attrs is a bag of attributes. Values may be string, bool, or any Go number type.
type Attrs map[string]any

// Request is one authorization question.
type Request struct {
	Subject     Attrs
	Resource    Attrs // must contain a non-empty string "type"
	Environment Attrs
	Action      string
}

// Effect is what a policy does when it applies.
type Effect string

const (
	Permit Effect = "permit"
	Forbid Effect = "forbid"
)

// Condition compares an attribute ("subject.role", "resource.sensitivity", "environment.network_zone")
// with either a literal Value or another attribute (Ref). Exactly one of them must be set.
type Condition struct {
	Attr  string `json:"attr"`
	Op    string `json:"op"`
	Value any    `json:"value,omitempty"`
	Ref   string `json:"ref,omitempty"`
}

// UnmarshalJSON rejects unknown fields and a null value.
func (c *Condition) UnmarshalJSON(b []byte) error {
	var raw struct {
		Attr  string          `json:"attr"`
		Op    string          `json:"op"`
		Value json.RawMessage `json:"value"`
		Ref   string          `json:"ref"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	c.Attr, c.Op, c.Ref, c.Value = raw.Attr, raw.Op, raw.Ref, nil
	if len(raw.Value) > 0 {
		if err := json.Unmarshal(raw.Value, &c.Value); err != nil {
			return err
		}
		if c.Value == nil {
			return errors.New("condition value must not be null")
		}
	}
	return nil
}

// Policy permits or forbids actions when every condition in When holds (AND). Express OR with several policies.
type Policy struct {
	ID            string      `json:"id"`
	Description   string      `json:"description,omitempty"`
	Effect        Effect      `json:"effect"`
	Actions       []string    `json:"actions"`                  // exact action names, or "*"
	ResourceTypes []string    `json:"resource_types,omitempty"` // optional scope
	When          []Condition `json:"when,omitempty"`
}

// PolicySet is a complete, self-contained set of policies.
type PolicySet struct {
	Levels   []string `json:"levels,omitempty"` // ordered low to high, used by level_gte / level_lt
	Policies []Policy `json:"policies"`
}

// Limits applied when a policy set is parsed or validated.
const (
	MaxPolicyBytes = 1 << 20
	MaxPolicies    = 1000
	MaxConditions  = 20
	MaxActions     = 50
	MaxTypes       = 20
	MaxLevels      = 16
	MaxListLen     = 64
)

var (
	idRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	actionRe = regexp.MustCompile(`^(\*|[a-z][a-z0-9_.]{0,63})$`)
	typeRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	levelRe  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	attrRe   = regexp.MustCompile(`^(subject|resource|environment)\.([a-z][a-z0-9_]{0,63})$`)
)

// ParsePolicySet decodes and validates a JSON policy set. Unknown fields, trailing data and oversized input are errors.
func ParsePolicySet(data []byte) (*PolicySet, error) {
	if len(data) > MaxPolicyBytes {
		return nil, fmt.Errorf("policy set larger than %d bytes", MaxPolicyBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var ps PolicySet
	if err := dec.Decode(&ps); err != nil {
		return nil, fmt.Errorf("policy set: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("policy set: unexpected data after the JSON document")
	}
	if err := ps.Validate(); err != nil {
		return nil, err
	}
	return &ps, nil
}

// Validate reports the first problem in the policy set, or nil.
func (ps *PolicySet) Validate() error {
	_, err := compile(ps)
	return err
}

// ---- compiled form ----

type scopeKind int

const (
	scopeSubject scopeKind = iota
	scopeResource
	scopeEnvironment
)

type attrPath struct {
	scope scopeKind
	name  string
	text  string // "subject.role", used in error messages (never values)
}

type opKind int

const (
	opEq opKind = iota
	opNeq
	opIn
	opNotIn
	opGt
	opGte
	opLt
	opLte
	opLevelGte
	opLevelLt
)

var opNames = map[string]opKind{
	"eq": opEq, "neq": opNeq, "in": opIn, "not_in": opNotIn,
	"gt": opGt, "gte": opGte, "lt": opLt, "lte": opLte,
	"level_gte": opLevelGte, "level_lt": opLevelLt,
}

type ccond struct {
	left attrPath
	op   opKind
	lit  any // normalised scalar, or []any for in / not_in
	ref  *attrPath
}

type cpolicy struct {
	id     string
	effect Effect
	types  map[string]struct{}
	conds  []ccond
}

type compiled struct {
	levels   map[string]int
	byAction map[string][]*cpolicy // policies applicable to each named action, in file order (includes wildcard ones)
	wild     []*cpolicy            // wildcard policies, used for actions no policy names
	count    int
}

func parseAttr(s string) (attrPath, error) {
	m := attrRe.FindStringSubmatch(s)
	if m == nil {
		return attrPath{}, fmt.Errorf("invalid attribute path %q (want subject.x, resource.x or environment.x)", s)
	}
	p := attrPath{name: m[2], text: s}
	switch m[1] {
	case "subject":
		p.scope = scopeSubject
	case "resource":
		p.scope = scopeResource
	default:
		p.scope = scopeEnvironment
	}
	return p, nil
}

func normScalar(v any) (any, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return x, true
	case float64:
		return x, x == x // NaN is not a usable value
	case float32:
		return float64(x), x == x
	case int:
		return float64(x), true
	case int8:
		return float64(x), true
	case int16:
		return float64(x), true
	case int32:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint:
		return float64(x), true
	case uint8:
		return float64(x), true
	case uint16:
		return float64(x), true
	case uint32:
		return float64(x), true
	case uint64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return nil, false
}

func compile(ps *PolicySet) (*compiled, error) {
	if ps == nil {
		return nil, errors.New("nil policy set")
	}
	if len(ps.Policies) > MaxPolicies {
		return nil, fmt.Errorf("more than %d policies", MaxPolicies)
	}
	if len(ps.Levels) > MaxLevels {
		return nil, fmt.Errorf("more than %d levels", MaxLevels)
	}
	c := &compiled{levels: map[string]int{}, byAction: map[string][]*cpolicy{}}
	for i, l := range ps.Levels {
		if !levelRe.MatchString(l) {
			return nil, fmt.Errorf("invalid level name %q", l)
		}
		if _, dup := c.levels[l]; dup {
			return nil, fmt.Errorf("duplicate level %q", l)
		}
		c.levels[l] = i
	}
	seen := map[string]bool{}
	var all []*cpolicy
	actionSets := make([][]string, len(ps.Policies))
	for i := range ps.Policies {
		p := &ps.Policies[i]
		if !idRe.MatchString(p.ID) {
			return nil, fmt.Errorf("policy %d: invalid id %q", i, p.ID)
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("duplicate policy id %q", p.ID)
		}
		seen[p.ID] = true
		if p.Effect != Permit && p.Effect != Forbid {
			return nil, fmt.Errorf("policy %s: effect must be %q or %q", p.ID, Permit, Forbid)
		}
		if len(p.Actions) == 0 || len(p.Actions) > MaxActions {
			return nil, fmt.Errorf("policy %s: need 1 to %d actions", p.ID, MaxActions)
		}
		for _, a := range p.Actions {
			if !actionRe.MatchString(a) {
				return nil, fmt.Errorf("policy %s: invalid action %q", p.ID, a)
			}
		}
		if len(p.ResourceTypes) > MaxTypes {
			return nil, fmt.Errorf("policy %s: more than %d resource types", p.ID, MaxTypes)
		}
		cp := &cpolicy{id: p.ID, effect: p.Effect}
		if len(p.ResourceTypes) > 0 {
			cp.types = map[string]struct{}{}
			for _, t := range p.ResourceTypes {
				if !typeRe.MatchString(t) {
					return nil, fmt.Errorf("policy %s: invalid resource type %q", p.ID, t)
				}
				cp.types[t] = struct{}{}
			}
		}
		if len(p.When) > MaxConditions {
			return nil, fmt.Errorf("policy %s: more than %d conditions", p.ID, MaxConditions)
		}
		for j, cd := range p.When {
			cc, err := compileCond(cd, c.levels)
			if err != nil {
				return nil, fmt.Errorf("policy %s condition %d: %w", p.ID, j, err)
			}
			cp.conds = append(cp.conds, cc)
		}
		all = append(all, cp)
		actionSets[i] = p.Actions
	}
	named := map[string]bool{}
	for i, p := range all {
		for _, a := range actionSets[i] {
			if a == "*" {
				c.wild = append(c.wild, p)
			} else {
				named[a] = true
			}
		}
	}
	for a := range named {
		for i, p := range all {
			for _, pa := range actionSets[i] {
				if pa == a || pa == "*" {
					c.byAction[a] = append(c.byAction[a], p)
					break
				}
			}
		}
	}
	c.count = len(all)
	return c, nil
}

func compileCond(cd Condition, levels map[string]int) (ccond, error) {
	var out ccond
	left, err := parseAttr(cd.Attr)
	if err != nil {
		return out, err
	}
	out.left = left
	op, ok := opNames[cd.Op]
	if !ok {
		return out, fmt.Errorf("unknown operator %q", cd.Op)
	}
	out.op = op
	hasVal, hasRef := cd.Value != nil, cd.Ref != ""
	if hasVal == hasRef {
		return out, errors.New("set exactly one of value and ref")
	}
	if hasRef {
		if op == opIn || op == opNotIn {
			return out, errors.New("in / not_in need a literal list, not ref")
		}
		r, err := parseAttr(cd.Ref)
		if err != nil {
			return out, err
		}
		out.ref = &r
	}
	if (op == opLevelGte || op == opLevelLt) && len(levels) == 0 {
		return out, errors.New("level operators need the policy set to define levels")
	}
	if !hasVal {
		return out, nil
	}
	switch op {
	case opIn, opNotIn:
		list, ok := cd.Value.([]any)
		if !ok || len(list) == 0 || len(list) > MaxListLen {
			return out, fmt.Errorf("in / not_in need a list of 1 to %d scalars", MaxListLen)
		}
		norm := make([]any, 0, len(list))
		for _, e := range list {
			n, ok := normScalar(e)
			if !ok {
				return out, errors.New("list elements must be strings, booleans or numbers")
			}
			norm = append(norm, n)
		}
		out.lit = norm
	case opEq, opNeq:
		n, ok := normScalar(cd.Value)
		if !ok {
			return out, errors.New("value must be a string, boolean or number")
		}
		out.lit = n
	case opGt, opGte, opLt, opLte:
		n, ok := normScalar(cd.Value)
		f, isNum := n.(float64)
		if !ok || !isNum {
			return out, errors.New("numeric operators need a number")
		}
		out.lit = f
	case opLevelGte, opLevelLt:
		s, ok := cd.Value.(string)
		if !ok {
			return out, errors.New("level operators need a level name")
		}
		if _, known := levels[s]; !known {
			return out, fmt.Errorf("unknown level %q", s)
		}
		out.lit = s
	}
	return out, nil
}

// ---- evaluation ----

type evalError struct{ kind, attr string }

func (e *evalError) Error() string { return e.kind + " " + e.attr }

func lookup(p attrPath, r *Request) (any, error) {
	var m Attrs
	switch p.scope {
	case scopeSubject:
		m = r.Subject
	case scopeResource:
		m = r.Resource
	default:
		m = r.Environment
	}
	raw, ok := m[p.name]
	if !ok {
		return nil, &evalError{"missing attribute", p.text}
	}
	v, ok := normScalar(raw)
	if !ok {
		return nil, &evalError{"unsupported attribute type for", p.text}
	}
	return v, nil
}

func sameKind(a, b any) bool {
	switch a.(type) {
	case string:
		_, ok := b.(string)
		return ok
	case bool:
		_, ok := b.(bool)
		return ok
	case float64:
		_, ok := b.(float64)
		return ok
	}
	return false
}

func (c *compiled) evalCond(cd *ccond, r *Request) (bool, error) {
	l, err := lookup(cd.left, r)
	if err != nil {
		return false, err
	}
	var rv any
	rname := ""
	if cd.ref != nil {
		rname = cd.ref.text
		if rv, err = lookup(*cd.ref, r); err != nil {
			return false, err
		}
	} else {
		rv = cd.lit
	}
	switch cd.op {
	case opEq, opNeq:
		if !sameKind(l, rv) {
			return false, &evalError{"type mismatch on", cd.left.text}
		}
		eq := l == rv
		return eq == (cd.op == opEq), nil
	case opIn, opNotIn:
		found, kind := false, false
		for _, e := range rv.([]any) {
			if sameKind(l, e) {
				kind = true
				if l == e {
					found = true
					break
				}
			}
		}
		if !kind {
			return false, &evalError{"type mismatch on", cd.left.text}
		}
		return found == (cd.op == opIn), nil
	case opGt, opGte, opLt, opLte:
		a, ok1 := l.(float64)
		b, ok2 := rv.(float64)
		if !ok1 || !ok2 {
			return false, &evalError{"type mismatch on", cd.left.text}
		}
		switch cd.op {
		case opGt:
			return a > b, nil
		case opGte:
			return a >= b, nil
		case opLt:
			return a < b, nil
		}
		return a <= b, nil
	case opLevelGte, opLevelLt:
		ls, ok1 := l.(string)
		rs, ok2 := rv.(string)
		if !ok1 || !ok2 {
			return false, &evalError{"type mismatch on", cd.left.text}
		}
		li, lok := c.levels[ls]
		ri, rok := c.levels[rs]
		if !lok {
			return false, &evalError{"unknown level for", cd.left.text}
		}
		if !rok {
			if rname == "" {
				rname = cd.left.text
			}
			return false, &evalError{"unknown level for", rname}
		}
		if cd.op == opLevelGte {
			return li >= ri, nil
		}
		return li < ri, nil
	}
	return false, &evalError{"unsupported operator on", cd.left.text}
}

func (p *cpolicy) matches(c *compiled, r *Request) (bool, error) {
	for i := range p.conds {
		ok, err := c.evalCond(&p.conds[i], r)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// Decision is the engine's answer. It never contains attribute values.
type Decision struct {
	Allowed bool
	Reason  string
	Permits []string // ids of permit policies that applied
	Forbids []string // ids of forbid policies that applied (including fail-closed ones)
	Errors  []string // evaluation errors: policy id and attribute name only
}

// Reasons.
const (
	ReasonPermitted   = "permitted"
	ReasonNoPermit    = "no applicable permit policy"
	ReasonForbidden   = "forbidden by policy"
	ReasonMalformed   = "malformed request"
	ReasonNoPolicySet = "no policy set loaded"
)

func (c *compiled) decide(r Request) Decision {
	if c == nil {
		return Decision{Reason: ReasonNoPolicySet}
	}
	rt, ok := r.Resource["type"].(string)
	if r.Action == "" || !ok || rt == "" {
		return Decision{Reason: ReasonMalformed}
	}
	list, known := c.byAction[r.Action]
	if !known {
		list = c.wild
	}
	var d Decision
	for _, p := range list {
		if p.types != nil {
			if _, in := p.types[rt]; !in {
				continue
			}
		}
		applies, err := p.matches(c, &r)
		if err != nil {
			d.Errors = append(d.Errors, p.id+": "+err.Error())
			if p.effect == Forbid {
				d.Forbids = append(d.Forbids, p.id) // fail closed
			}
			continue
		}
		if !applies {
			continue
		}
		if p.effect == Forbid {
			d.Forbids = append(d.Forbids, p.id)
		} else {
			d.Permits = append(d.Permits, p.id)
		}
	}
	switch {
	case len(d.Forbids) > 0:
		d.Reason = ReasonForbidden
	case len(d.Permits) > 0:
		d.Allowed, d.Reason = true, ReasonPermitted
	default:
		d.Reason = ReasonNoPermit
	}
	return d
}

func truncate(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > 128 {
		s = strings.ToValidUTF8(s[:128], "")
	}
	return s
}
