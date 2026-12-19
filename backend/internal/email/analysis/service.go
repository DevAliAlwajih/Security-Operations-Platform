package analysis

import (
	"context"
	"fmt"
	"log/slog"
)

// Service runs the local rules and the model, then combines both results.
type Service struct {
	rules Analyzer
	model Analyzer
}

func NewService(rules, model Analyzer) *Service {
	return &Service{rules: rules, model: model}
}

func (s *Service) Analyze(ctx context.Context, email, language string) (Result, bool, error) {
	if language != "ar" {
		language = "en"
	}

	rulesResult, err := s.rules.Analyze(ctx, email)
	if err != nil {
		return Result{}, false, fmt.Errorf("%w: rules: %w", ErrUnavailable, err)
	}

	var (
		modelResult Result
		modelErr    error
	)
	if la, ok := s.model.(LanguageAnalyzer); ok {
		modelResult, modelErr = la.AnalyzeWithLanguage(ctx, email, language)
	} else {
		modelResult, modelErr = s.model.Analyze(ctx, email)
	}

	if modelErr != nil {
		slog.Warn("model failed", "error", modelErr)
	}
	return Combine(rulesResult, modelResult, modelErr)
}
