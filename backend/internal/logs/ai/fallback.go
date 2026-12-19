package ai

import (
	"errors"
	"regexp"
	"strconv"
	"strings"

	"securityplatform/internal/logs/plan"
)

// ErrNoRule is returned when the local rule-based translator does not understand the question.
var ErrNoRule = errors.New("the offline translator does not recognise this question; edit the plan manually or retry when AI is available")

var (
	reFailN   = regexp.MustCompile(`(\d+)\s*(?:\+|or more|plus)?\s*(?:failed|failures?|fails?|unsuccessful)`)
	reWithin  = regexp.MustCompile(`(?:within|in the next|inside)\s+(\d+)\s*(?:min|minute|minutes|m)\b`)
	reTop     = regexp.MustCompile(`\btop\s+(\d+)?\s*(ips?|users?|paths?|endpoints?)`)
	reWith    = regexp.MustCompile(`\b(ips?|users?)\b.*?\b(\d+)\s*(?:\+|or more|plus)?\s*(?:failed|failures?|fails?)`)
	reRawIPv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

func atoiDef(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return d
}

func failedEvent() plan.Cond { return plan.Cond{Field: "event", Op: "eq", Value: "login_failed"} }

// RuleTranslate is the offline recovery path: a small set of deterministic patterns for the most
// common investigation questions. It runs locally on the raw question and sends nothing anywhere.
func RuleTranslate(question string) (*plan.Plan, error) {
	q := strings.ToLower(strings.Join(strings.Fields(question), " "))
	failed := strings.Contains(q, "fail")
	admin := strings.Contains(q, "admin")
	keyField := "ip"
	if strings.Contains(q, "which user") || strings.Contains(q, "what user") || strings.Contains(q, "users that") || strings.Contains(q, "users who") {
		keyField = "user"
	}
	var steps []plan.Step

	switch {
	case failed && admin && (strings.Contains(q, "then") || strings.Contains(q, "after") || strings.Contains(q, "followed") || strings.Contains(q, "within")):
		n, w := 5, 10
		if m := reFailN.FindStringSubmatch(q); m != nil {
			n = atoiDef(m[1], 5)
		}
		if m := reWithin.FindStringSubmatch(q); m != nil {
			w = atoiDef(m[1], 10)
		}
		steps = []plan.Step{{Op: plan.OpSequence, Key: keyField,
			First:         &plan.Stage{Conds: []plan.Cond{failedEvent()}, MinCount: n},
			Then:          &plan.Stage{Conds: []plan.Cond{{Field: "path", Op: "prefix", Value: "/admin"}}},
			WithinMinutes: w}}
	case failed && reTop.MatchString(q):
		m := reTop.FindStringSubmatch(q)
		by := map[string]string{"ip": "ip", "us": "user", "pa": "path", "en": "path"}[m[2][:2]]
		steps = []plan.Step{
			{Op: plan.OpFilter, Conds: []plan.Cond{failedEvent()}},
			{Op: plan.OpGroupCount, GroupBy: by},
			{Op: plan.OpSortLimit, SortBy: "count", Desc: true, Limit: atoiDef(m[1], 10)},
		}
	case failed && reWith.MatchString(q):
		m := reWith.FindStringSubmatch(q)
		by := "ip"
		if strings.HasPrefix(m[1], "user") {
			by = "user"
		}
		steps = []plan.Step{
			{Op: plan.OpFilter, Conds: []plan.Cond{failedEvent()}},
			{Op: plan.OpGroupCount, GroupBy: by},
			{Op: plan.OpThreshold, Min: atoiDef(m[2], 5)},
			{Op: plan.OpSortLimit, SortBy: "count", Desc: true, Limit: 1000},
		}
	case failed && reRawIPv4.MatchString(q):
		steps = []plan.Step{{Op: plan.OpFilter, Conds: []plan.Cond{failedEvent(), {Field: "ip", Op: "eq", Value: reRawIPv4.FindString(q)}}}}
	case strings.Contains(q, "server error") || strings.Contains(q, "5xx") || strings.Contains(q, "500"):
		conds := []plan.Cond{{Field: "status", Op: "gte", Value: "500"}}
		if ip := reRawIPv4.FindString(q); ip != "" {
			conds = append(conds, plan.Cond{Field: "ip", Op: "eq", Value: ip})
		}
		steps = []plan.Step{{Op: plan.OpFilter, Conds: conds}}
	case admin:
		steps = []plan.Step{{Op: plan.OpFilter, Conds: []plan.Cond{{Field: "path", Op: "prefix", Value: "/admin"}}}}
		if strings.Contains(q, "which ip") || strings.Contains(q, "by ip") || strings.Contains(q, "per ip") {
			steps = append(steps, plan.Step{Op: plan.OpGroupCount, GroupBy: "ip"},
				plan.Step{Op: plan.OpSortLimit, SortBy: "count", Desc: true, Limit: 1000})
		}
	default:
		return nil, ErrNoRule
	}
	p := &plan.Plan{Question: question, Steps: steps}
	if len(p.Question) > plan.MaxQuestionSize {
		p.Question = p.Question[:plan.MaxQuestionSize]
	}
	if err := plan.Validate(p); err != nil {
		return nil, err
	}
	return p, nil
}
