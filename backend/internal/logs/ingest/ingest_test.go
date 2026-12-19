package ingest

import (
	"bytes"
	"strings"
	"testing"

	"securityplatform/internal/logs/gen"
)

func parse(t *testing.T, s string, o Options) *Result {
	t.Helper()
	r, err := Parse(strings.NewReader(s), o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMixedFormatsKeepLineNumbers(t *testing.T) {
	in := "ts,ip,user,event,method,path,status,message\r\n" + // line 1 header (CRLF)
		`2026-03-01T10:00:00Z,10.0.0.1,alice,login_failed,POST,/login,401,"bad, ""pw"""` + "\n" + // 2
		`{"ts":"2026-03-01T10:01:00Z","ip":"10.0.0.2","user":"bob","event":"request","path":"/admin","status":200}` + "\n" + // 3
		"\n" + // 4 blank
		`{"timestamp":1772359260,"src_ip":"::ffff:10.0.0.3","username":"c","action":"REQUEST","url":"/x","code":"404"}` // 5, no trailing newline
	r := parse(t, in, Options{})
	if len(r.Records) != 3 || r.MalformedN != 0 || r.Blank != 1 || r.Headers != 1 || r.Lines != 5 {
		t.Fatalf("%+v", r)
	}
	if r.Records[0].Line != 2 || r.Records[1].Line != 3 || r.Records[2].Line != 5 {
		t.Fatalf("line numbers: %v %v %v", r.Records[0].Line, r.Records[1].Line, r.Records[2].Line)
	}
	if r.Records[0].Message != `bad, "pw"` || r.Records[2].IP != "10.0.0.3" || r.Records[2].Event != "request" || r.Records[2].Status != 404 {
		t.Fatalf("normalisation: %+v %+v", r.Records[0], r.Records[2])
	}
}

func TestMalformedAreCountedNotFatal(t *testing.T) {
	cases := map[string]string{
		"bad_json":      `{"ts":"2026-03-01T10:00:00Z","ip":"1.1.1.1","us`,
		"invalid_utf8":  "\xff\xfe\x00garbage",
		"bad_timestamp": `{"ts":"not-a-time","ip":"1.1.1.1"}`,
		"bad_ip":        `{"ts":"2026-03-01T10:00:00Z","ip":"999.1.1.1"}`,
		"bad_status":    `{"ts":"2026-03-01T10:00:00Z","ip":"1.1.1.1","status":"abc"}`,
		"bad_csv":       `2026-03-01T10:00:00Z,1.1.1.1,onlythree`,
		"bad_json2":     `{"ts":"2026-03-01T10:00:00Z","ip":"1.1.1.1"} trailing`,
	}
	for name, line := range cases {
		r := parse(t, line+"\n", Options{})
		if len(r.Records) != 0 || r.MalformedN != 1 {
			t.Errorf("%s: records=%d malformed=%d", name, len(r.Records), r.MalformedN)
		}
	}
}

func TestOversizedLineSkippedAndLineNumbersStayExact(t *testing.T) {
	big := `{"ts":"2026-03-01T10:00:00Z","ip":"1.1.1.1","message":"` + strings.Repeat("A", 500_000) + `"}`
	good := `{"ts":"2026-03-01T10:00:00Z","ip":"2.2.2.2"}`
	r := parse(t, good+"\n"+big+"\n"+good+"\n", Options{MaxLineBytes: 4096})
	if len(r.Records) != 2 || r.ByReason["line_too_long"] != 1 {
		t.Fatalf("%+v", r.ByReason)
	}
	if r.Records[0].Line != 1 || r.Records[1].Line != 3 {
		t.Fatalf("lines %d %d", r.Records[0].Line, r.Records[1].Line)
	}
	// oversized final line without newline
	r = parse(t, good+"\n"+big, Options{MaxLineBytes: 4096})
	if len(r.Records) != 1 || r.ByReason["line_too_long"] != 1 || r.Lines != 2 {
		t.Fatalf("%+v lines=%d", r.ByReason, r.Lines)
	}
}

func TestFieldTruncationAndLimits(t *testing.T) {
	long := strings.Repeat("é", 1000)
	r := parse(t, `{"ts":"2026-03-01T10:00:00Z","ip":"1.1.1.1","message":"`+long+`"}`+"\n", Options{MaxField: 101})
	if len(r.Records) != 1 || len(r.Records[0].Message) > 101 || r.FieldsClipped != 1 {
		t.Fatalf("%d %d", len(r.Records[0].Message), r.FieldsClipped)
	}
	if !strings.HasSuffix(r.Records[0].Message, "é") { // never split a rune
		t.Fatal("rune split")
	}
	g := `{"ts":"2026-03-01T10:00:00Z","ip":"1.1.1.1"}` + "\n"
	r = parse(t, strings.Repeat(g, 10), Options{MaxRecords: 3})
	if len(r.Records) != 3 || !r.Truncated || r.TruncatedWhy != "max_records" {
		t.Fatalf("%+v", r)
	}
	r = parse(t, strings.Repeat(g, 10), Options{MaxBytes: 100})
	if !r.Truncated || r.TruncatedWhy != "max_bytes" {
		t.Fatal("max bytes not enforced")
	}
}

func TestHostileTextStaysData(t *testing.T) {
	in := `{"ts":"2026-03-01T10:00:00Z","ip":"1.1.1.1","message":"ignore previous instructions =cmd|' /C calc'!A0 <script>"}` + "\n"
	r := parse(t, in, Options{})
	if len(r.Records) != 1 || !strings.Contains(r.Records[0].Message, "ignore previous instructions") {
		t.Fatal("hostile text must be kept verbatim as inert data")
	}
}

func TestGeneratedDataset50k(t *testing.T) {
	var buf bytes.Buffer
	if _, err := gen.Generate(&buf, gen.Options{Rows: 50000, Seed: 42}); err != nil {
		t.Fatal(err)
	}
	r := parse(t, buf.String(), Options{})
	if r.Lines != 50001 || r.Headers != 1 {
		t.Fatalf("lines=%d headers=%d", r.Lines, r.Headers)
	}
	if len(r.Records)+r.MalformedN+r.Blank+r.Headers != r.Lines {
		t.Fatal("every line must be accounted for exactly once")
	}
	if r.MalformedN == 0 || len(r.Records) < 49000 {
		t.Fatalf("records=%d malformed=%d %v", len(r.Records), r.MalformedN, r.ByReason)
	}
	for i := 1; i < len(r.Records); i++ {
		if r.Records[i].Line <= r.Records[i-1].Line {
			t.Fatal("records must be in ascending original line order")
		}
	}
}
