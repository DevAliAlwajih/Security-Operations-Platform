package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzSanitize: never panics; output is bounded valid UTF-8; no IPv4/e-mail survives masking;
// and restoring placeholders inside a JSON document always yields valid JSON.
func FuzzSanitize(f *testing.F) {
	for _, s := range []string{
		headline, `show 10.0.0.1/8 and a@b.co "quoted \" text"`, "unterminated \"quote 1.2.3.4", "it's 'fine' {IP_1} {STR_9}",
		"ipv6 2001:db8::ff00:42:8329 /etc/passwd AKIAIOSFODNN7EXAMPLE12345", "\x00\x1b[31m red", "`tick 1.2.3.4`",
		"1.2.3.4.5.6.7.8", "a@b.c.d.e@f.gh", strings.Repeat("9", 30), "'a b' '/c' 'd'", "x:'/p'", "(/etc/passwd)",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, q string) {
		clean, m, err := Sanitize(q)
		if err != nil {
			return
		}
		if !utf8.ValidString(clean) || utf8.RuneCountInString(clean) > MaxQuestionRunes*2 {
			t.Fatalf("bad output %q", clean)
		}
		if s := reIPv4.FindString(clean); s != "" {
			t.Fatalf("IPv4 %q survived in %q", s, clean)
		}
		if s := reEmail.FindString(clean); s != "" {
			t.Fatalf("e-mail %q survived in %q", s, clean)
		}
		if strings.ContainsAny(clean, "\"`") {
			t.Fatalf("quote character survived: %q", clean)
		}
		doc, _ := json.Marshal(map[string]string{"v": clean})
		restored, err := m.Restore(string(doc))
		if err != nil {
			t.Fatalf("restore: %v", err)
		}
		var back map[string]string
		if err := json.Unmarshal([]byte(restored), &back); err != nil {
			t.Fatalf("restored text is not valid JSON: %v\n%s", err, restored)
		}
	})
}

func randLiteral(r *rand.Rand) string {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	word := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[r.Intn(len(alpha))]
		}
		return string(b)
	}
	switch r.Intn(7) {
	case 0:
		return fmt.Sprintf("%d.%d.%d.%d", r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256))
	case 1:
		return fmt.Sprintf("%s@%s.example", word(6), word(5))
	case 2:
		return fmt.Sprintf("2001:db8:%x::%x", r.Intn(65535), r.Intn(65535))
	case 3:
		return "/" + word(6) + "/" + word(4)
	case 4:
		return word(26 + r.Intn(10)) // key/token-like
	case 5:
		return fmt.Sprintf("%d", 1000000000+r.Intn(900000000)) // long number (account-like)
	}
	return fmt.Sprintf("%s é %s", word(5), word(5)) // unicode phrase with a space
}

// Property: for random questions containing random literals, NO literal ever appears in any request
// body a provider receives, across the first request and the repair retry.
func TestZeroLeakProperty(t *testing.T) {
	var reqs int
	f := newFake(t, func(n int, w http.ResponseWriter, _ *http.Request) {
		reqs++
		// First answer is invalid on purpose so the repair request (which carries an error message) is exercised too.
		if n%2 == 1 {
			fmt.Fprint(w, completion(`{"steps":[{"op":"filter","conds":[{"field":"ip","op":"cidr","value":"{IP_1}"}]}]}`))
			return
		}
		fmt.Fprint(w, completion(goodPlan))
	})
	tr := newTr(nil, f.provider("p"))
	for seed := int64(1); seed <= 3; seed++ {
		r := rand.New(rand.NewSource(seed * 2026))
		for i := 0; i < 150; i++ {
			var lits []string
			var b strings.Builder
			b.WriteString("did ")
			for j, n := 0, 1+r.Intn(3); j < n; j++ {
				l := randLiteral(r)
				lits = append(lits, l)
				pre := []string{"", "(", "[", "=", ":", ","}[r.Intn(6)]
				post := []string{"", ")", "]", ",", ".", "?", ";"}[r.Intn(7)]
				switch r.Intn(3) {
				case 0:
					fmt.Fprintf(&b, "%s\"%s\"%s ", pre, l, post)
				case 1:
					fmt.Fprintf(&b, "%s'%s'%s ", pre, l, post)
				default:
					if strings.ContainsAny(l, " é") {
						fmt.Fprintf(&b, "%s\"%s\"%s ", pre, l, post)
					} else {
						fmt.Fprintf(&b, "%s%s%s ", pre, l, post)
					}
				}
			}
			b.WriteString("have 5 failed logins then admin within 10 minutes")
			before := len(f.allBodies())
			tr.cache = nil // keep every iteration hitting the provider
			// A translation error does not excuse the traffic already sent:
			// the leak check below must run on every iteration, error or not.
			_, _ = tr.Translate(context.Background(), "u", b.String())
			sent := f.allBodies()[before:]
			for _, l := range lits {
				if strings.Contains(sent, l) {
					t.Fatalf("iteration %d: LEAK of %q\nquestion: %s\nrequest(s):\n%s", i, l, b.String(), sent)
				}
			}
		}
	}
	if reqs < 600 {
		t.Fatalf("expected the provider to be exercised, got %d requests", reqs)
	}
}
