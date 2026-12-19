package plan

import (
	"strings"
	"testing"
)

const goodSeq = `{"steps":[{"op":"sequence","key":"ip",
 "first":{"conds":[{"field":"event","op":"eq","value":"login_failed"}],"min_count":5},
 "then":{"conds":[{"field":"path","op":"prefix","value":"/admin"}]},"within_minutes":10}]}`

func TestDecodeAcceptsGoodPlan(t *testing.T) {
	p, err := Decode(strings.NewReader(goodSeq))
	if err != nil {
		t.Fatal(err)
	}
	if got := Describe(p.Steps[0]); !strings.Contains(got, "at least 5 rows") || !strings.Contains(got, "within 10 min") {
		t.Fatal(got)
	}
}

func TestDecodeRejects(t *testing.T) {
	bad := map[string]string{
		"unknown field":      `{"steps":[{"op":"filter","conds":[{"field":"ip","op":"eq","value":"1.1.1.1"}],"sql":"drop"}]}`,
		"trailing":           goodSeq + `{"x":1}`,
		"not json":           `hello`,
		"empty":              `{"steps":[]}`,
		"unknown op":         `{"steps":[{"op":"exec"}]}`,
		"unknown field name": `{"steps":[{"op":"filter","conds":[{"field":"password","op":"eq","value":"x"}]}]}`,
		"op not for field":   `{"steps":[{"op":"filter","conds":[{"field":"status","op":"contains","value":"2"}]}]}`,
		"bad status":         `{"steps":[{"op":"filter","conds":[{"field":"status","op":"eq","value":"abc"}]}]}`,
		"bad ts":             `{"steps":[{"op":"filter","conds":[{"field":"ts","op":"gte","value":"yesterday"}]}]}`,
		"bad cidr":           `{"steps":[{"op":"filter","conds":[{"field":"ip","op":"cidr","value":"10.0.0.0/99"}]}]}`,
		"bad regex":          `{"steps":[{"op":"filter","conds":[{"field":"path","op":"regex","value":"(("}]}]}`,
		"regex too long":     `{"steps":[{"op":"filter","conds":[{"field":"path","op":"regex","value":"` + strings.Repeat("a", 201) + `"}]}]}`,
		"threshold on rows":  `{"steps":[{"op":"threshold","min":2}]}`,
		"filter on groups":   `{"steps":[{"op":"group_count","group_by":"ip"},{"op":"filter","conds":[{"field":"ip","op":"eq","value":"1.1.1.1"}]}]}`,
		"group_by message":   `{"steps":[{"op":"group_count","group_by":"message"}]}`,
		"window zero":        strings.Replace(goodSeq, `"within_minutes":10`, `"within_minutes":0`, 1),
		"min_count zero":     strings.Replace(goodSeq, `"min_count":5`, `"min_count":0`, 1),
		"huge limit":         `{"steps":[{"op":"group_count","group_by":"ip"},{"op":"sort_limit","sort_by":"count","limit":99999999}]}`,
		"sort ts on groups":  `{"steps":[{"op":"group_count","group_by":"ip"},{"op":"sort_limit","sort_by":"ts","limit":5}]}`,
		"in needs values":    `{"steps":[{"op":"filter","conds":[{"field":"ip","op":"in"}]}]}`,
		"value with in":      `{"steps":[{"op":"filter","conds":[{"field":"ip","op":"in","value":"1.1.1.1","values":["a"]}]}]}`,
	}
	for name, in := range bad {
		if _, err := Decode(strings.NewReader(in)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestLimits(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"steps":[`)
	for i := 0; i < MaxSteps+1; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		sb.WriteString(`{"op":"filter","conds":[{"field":"ip","op":"eq","value":"1.1.1.1"}]}`)
	}
	sb.WriteString(`]}`)
	if _, err := Decode(strings.NewReader(sb.String())); err == nil || !strings.Contains(err.Error(), "too many steps") {
		t.Fatalf("%v", err)
	}
	if _, err := Decode(strings.NewReader(`{"steps":[],"question":"` + strings.Repeat("a", MaxPlanBytes) + `"}`)); err == nil {
		t.Fatal("oversized plan must be rejected")
	}
}
