package analysis

import "context"

type Verdict int

const (
	Unknown Verdict = iota // القيمة الافتراضية، ولا تعني "آمن" أبداً
	NoSignsFound
	Suspicious
	Phishing
)

type Result struct {
	Verdict Verdict
	Reasons []string
	Advice  string
}

type Analyzer interface {
	Analyze(ctx context.Context, email string) (Result, error)
}

type LanguageAnalyzer interface {
	AnalyzeWithLanguage(ctx context.Context, email, language string) (Result, error)
}
