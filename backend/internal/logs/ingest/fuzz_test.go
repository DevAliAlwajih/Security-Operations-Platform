package ingest

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzParse: for ANY byte input the parser must not panic and must account for every line exactly once.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"", "\n", "\r\n\r\n",
		`{"ts":"2026-03-01T10:00:00Z","ip":"1.2.3.4"}` + "\n",
		"ts,ip,user,event,method,path,status,message\n2026-03-01T10:00:00Z,1.2.3.4,a,login_failed,POST,/login,401,\"x,\"\"y\"\n",
		`{"ts":1772359260,"ip":"::ffff:1.2.3.4","status":"99999"}`,
		"\xff\xfe\x00{", `{"ts":"2026-03-01T10:00:00Z","ip":"1.2.3.4","message":"` + strings.Repeat("é", 700) + `"}`,
		`{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{`, "\"unterminated,csv\n", ",,,,,,,\n", "ts\n", "ts,ip\n1,2\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		o := Options{MaxLineBytes: 256, MaxField: 32}
		res, err := Parse(strings.NewReader(string(data)), o)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Truncated {
			return
		}
		if got := len(res.Records) + res.MalformedN + res.Blank + res.Headers; got != res.Lines {
			t.Fatalf("accounting: records %d + malformed %d + blank %d + headers %d != lines %d", len(res.Records), res.MalformedN, res.Blank, res.Headers, res.Lines)
		}
		sum := 0
		for _, n := range res.ByReason {
			sum += n
		}
		if sum != res.MalformedN {
			t.Fatalf("by-reason sum %d != malformed %d", sum, res.MalformedN)
		}
		prev := 0
		for _, r := range res.Records {
			if r.Line <= prev || r.Line > res.Lines {
				t.Fatalf("line numbers must ascend within 1..%d: %d after %d", res.Lines, r.Line, prev)
			}
			prev = r.Line
			if r.IP == "" || r.TS.IsZero() || r.Status < 0 || r.Status > 999 {
				t.Fatalf("invalid record accepted: %+v", r)
			}
			for _, s := range []string{r.User, r.Event, r.Method, r.Path, r.Message} {
				if len(s) > 32 || !utf8.ValidString(s) {
					t.Fatalf("field not bounded/valid: %q", s)
				}
			}
		}
	})
}
