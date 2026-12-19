package plan

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzDecode: arbitrary bytes never panic; anything accepted re-validates, describes and round-trips.
func FuzzDecode(f *testing.F) {
	f.Add(goodSeq)
	f.Add(`{"steps":[{"op":"filter","conds":[{"field":"ip","op":"cidr","value":"10.0.0.0/8"}]}]}`)
	f.Add(`{"steps":[{"op":"group_count","group_by":"ip"},{"op":"threshold","min":2,"max":9},{"op":"sort_limit","sort_by":"count","desc":true,"limit":5}]}`)
	f.Add(`{"steps":[{"op":"filter","conds":[{"field":"path","op":"regex","value":"(a+)+$"}]}]}`)
	f.Add(`{"steps":null}`)
	f.Add(`[`)
	f.Fuzz(func(t *testing.T, in string) {
		p, err := Decode(strings.NewReader(in))
		if err != nil {
			return
		}
		if err := Validate(p); err != nil {
			t.Fatalf("accepted plan fails re-validation: %v", err)
		}
		for _, s := range p.Steps {
			if Describe(s) == "" {
				t.Fatal("empty description")
			}
		}
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		p2, err := Decode(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("round trip rejected: %v\n%s", err, b)
		}
		b2, _ := json.Marshal(p2)
		if string(b) != string(b2) {
			t.Fatalf("round trip not stable:\n%s\n%s", b, b2)
		}
	})
}
