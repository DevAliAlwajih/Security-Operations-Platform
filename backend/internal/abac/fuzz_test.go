package abac

import (
	"os"
	"testing"
)

// Arbitrary bytes must never panic the parser; whatever parses must load and answer any request without panicking.
func FuzzParsePolicySet(f *testing.F) {
	if b, err := os.ReadFile("testdata/default-policies.json"); err == nil {
		f.Add(b)
	}
	f.Add([]byte(`{"policies":[{"id":"p","effect":"permit","actions":["*"],"when":[{"attr":"subject.a","op":"in","value":[1,"x",true]}]}]}`))
	f.Add([]byte(`{"levels":["a","b"],"policies":[{"id":"p","effect":"forbid","actions":["x"],"when":[{"attr":"subject.l","op":"level_gte","ref":"resource.l"}]}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ps, err := ParsePolicySet(data)
		if err != nil {
			return
		}
		e := New(&MemorySink{})
		if err := e.Load(ps); err != nil {
			t.Fatalf("a parsed set must load: %v", err)
		}
		for _, r := range []Request{
			{Subject: Attrs{"a": "x", "l": "a", "id": "u"}, Resource: Attrs{"type": "t", "l": "b"}, Environment: Attrs{"b": 1}, Action: "x"},
			{Subject: nil, Resource: Attrs{"type": "t"}, Action: "other"},
			{Subject: Attrs{"a": []int{1}, "l": 3.5}, Resource: Attrs{"type": "t", "l": true}, Action: "x"},
		} {
			e.Decide(r)
		}
	})
}

// Random attribute values must never panic evaluation, and an empty policy set must never allow anything.
func FuzzDecide(f *testing.F) {
	f.Add("log.ask", "analyst", "soc", "x", 3.0, true)
	f.Fuzz(func(t *testing.T, action, role, dept, typ string, n float64, b bool) {
		e := defaultEngine(t)
		e.Decide(Request{
			Subject:     Attrs{"id": role, "role": role, "department": dept, "clearance": dept, "ai_consent": b},
			Resource:    Attrs{"type": typ, "department": dept, "sensitivity": role, "ai_egress": dept, "file_count": n, "owner_id": role},
			Environment: Attrs{"session_status": role, "network_zone": dept},
			Action:      action,
		})
		empty := New(nil)
		if err := empty.Load(&PolicySet{}); err != nil {
			t.Fatal(err)
		}
		if empty.Decide(Request{Resource: Attrs{"type": typ}, Action: action}).Allowed {
			t.Fatal("an empty policy set must deny everything")
		}
	})
}
