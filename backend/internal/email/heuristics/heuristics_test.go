package heuristics

import (
	"context"
	"slices"
	"testing"
)

func TestAnalyze(t *testing.T) {
	tests := []struct {
		name  string
		email string
		want  []string
	}{
		{"no link", "Hello, see you tomorrow.", nil},
		{"normal link", "Visit https://example.com/login", nil},
		{"ip link", "Verify at http://192.0.2.10/login now", []string{ReasonIPLink}},
		{"ip link before period", "Go to http://192.0.2.10.", []string{ReasonIPLink}},
		{"ipv6 link", "Go to http://[2001:db8::1]/a", []string{ReasonIPLink}},
		{"uppercase scheme", "HTTP://192.0.2.10", []string{ReasonIPLink}},
		{"userinfo", "https://bank.example@evil.example/x", []string{ReasonUserLink}},
		{"repeated reason", "http://192.0.2.1 http://192.0.2.2", []string{ReasonIPLink}},
		{"at sign in query", "https://example.com/?mail=a@b.example", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Analyzer{}.Analyze(context.Background(), tt.email)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.Reasons, tt.want) {
				t.Errorf("reasons = %q, want %q", got.Reasons, tt.want)
			}
		})
	}
}
