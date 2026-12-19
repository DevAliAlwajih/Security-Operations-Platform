// Package llm contains the model clients.
package llm

import (
	"context"

	"securityplatform/internal/email/analysis"
)

// Mock stands in for the real model during development and tests.
type Mock struct {
	Result analysis.Result
	Err    error
}

// NewMock returns a mock that clearly says no real AI analysis happened.
func NewMock() Mock {
	return Mock{Result: analysis.Result{
		Verdict: analysis.NoSignsFound,
		Reasons: []string{"Mock analyzer: no real AI analysis was performed"},
	}}
}

func (m Mock) Analyze(ctx context.Context, _ string) (analysis.Result, error) {
	if err := ctx.Err(); err != nil {
		return analysis.Result{}, err
	}
	return m.Result, m.Err
}
