package analysis

import (
	"context"
	"errors"
	"testing"
)

type fake struct {
	result Result
	err    error
}

func (f fake) Analyze(context.Context, string) (Result, error) { return f.result, f.err }

type langFake struct {
	gotLang string
	result  Result
}

func (f *langFake) Analyze(context.Context, string) (Result, error) {
	return f.result, nil
}

func (f *langFake) AnalyzeWithLanguage(_ context.Context, _ string, language string) (Result, error) {
	f.gotLang = language
	return f.result, nil
}

func TestService(t *testing.T) {
	clean := fake{result: Result{Verdict: NoSignsFound}}
	broken := fake{err: errors.New("broken")}

	got, _, err := NewService(clean, clean).Analyze(context.Background(), "hi", "en")
	if err != nil || got.Verdict != NoSignsFound {
		t.Fatalf("got %v, %v", got, err)
	}

	_, _, err = NewService(broken, clean).Analyze(context.Background(), "hi", "en")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("rules failure: error = %v", err)
	}

	lf := &langFake{result: Result{Verdict: Phishing, Advice: "لا تنقر"}}
	got, _, err = NewService(clean, lf).Analyze(context.Background(), "hi", "ar")
	if err != nil || lf.gotLang != "ar" || got.Advice != "لا تنقر" {
		t.Fatalf("language forwarding failed: gotLang=%q, res=%+v, err=%v", lf.gotLang, got, err)
	}
}
