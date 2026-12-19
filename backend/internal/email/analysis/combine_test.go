package analysis

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestCombine(t *testing.T) {
	timeout := context.DeadlineExceeded
	clean := Result{Verdict: NoSignsFound}
	link := Result{Verdict: Suspicious, Reasons: []string{"link"}}
	bad := Result{Verdict: Phishing, Reasons: []string{"model"}}

	tests := []struct {
		name        string
		rules       Result
		model       Result
		modelErr    error
		wantVerdict Verdict
		wantReasons []string
		wantPartial bool
		wantErr     error
	}{
		{name: "model cannot lower rules", rules: link, model: clean, wantVerdict: Suspicious, wantReasons: []string{"link"}},
		{name: "model raises verdict", rules: clean, model: bad, wantVerdict: Phishing, wantReasons: []string{"model"}},
		{name: "reasons are merged", rules: link, model: bad, wantVerdict: Phishing, wantReasons: []string{"link", "model"}},
		{name: "both clean", rules: clean, model: clean, wantVerdict: NoSignsFound},
		{name: "model down, rules found risk", rules: link, modelErr: timeout, wantVerdict: Suspicious, wantReasons: []string{"link"}, wantPartial: true},
		{name: "model down, rules clean", rules: clean, modelErr: timeout, wantErr: ErrUnavailable},
		{name: "cause is preserved", rules: clean, modelErr: timeout, wantErr: context.DeadlineExceeded},
		{name: "error wins over verdict", rules: clean, model: bad, modelErr: timeout, wantErr: ErrUnavailable},
		{name: "unknown without error", rules: clean, model: Result{}, wantErr: ErrUnavailable},
		{name: "unknown, rules found risk", rules: link, model: Result{}, wantVerdict: Suspicious, wantReasons: []string{"link"}, wantPartial: true},
		{name: "verdict above range", rules: clean, model: Result{Verdict: 99}, wantErr: ErrUnavailable},
		{name: "verdict below range", rules: clean, model: Result{Verdict: -1}, wantErr: ErrUnavailable},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, partial, err := Combine(tt.rules, tt.model, tt.modelErr)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if got.Verdict != tt.wantVerdict {
				t.Errorf("verdict = %d, want %d", got.Verdict, tt.wantVerdict)
			}
			if !slices.Equal(got.Reasons, tt.wantReasons) {
				t.Errorf("reasons = %q, want %q", got.Reasons, tt.wantReasons)
			}
			if partial != tt.wantPartial {
				t.Errorf("partial = %v, want %v", partial, tt.wantPartial)
			}
		})
	}
}

func TestCombineDoesNotShareReasons(t *testing.T) {
	for _, modelErr := range []error{nil, context.DeadlineExceeded} {
		rules := Result{Verdict: Suspicious, Reasons: []string{"link"}}

		got, _, err := Combine(rules, Result{Verdict: NoSignsFound}, modelErr)
		if err != nil {
			t.Fatal(err)
		}
		got.Reasons[0] = "changed"

		if rules.Reasons[0] != "link" {
			t.Errorf("modelErr=%v: input slice was modified", modelErr)
		}
	}
}
