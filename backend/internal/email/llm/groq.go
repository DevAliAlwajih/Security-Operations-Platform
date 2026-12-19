package llm

import (
	"context"
	"errors"
	"net/http"

	"securityplatform/internal/email/analysis"
)

// Groq implements analysis.Analyzer using Groq's OpenAI-compatible chat completions endpoint.
type Groq struct {
	apiKey   string
	model    string
	endpoint string
	client   *http.Client
}

// NewGroq creates a Groq analyzer for the given API key, model, and endpoint.
func NewGroq(apiKey, model, endpoint string) *Groq {
	return &Groq{
		apiKey:   apiKey,
		model:    model,
		endpoint: endpoint,
		client:   newNoRedirectClient(),
	}
}

type groqRequest struct {
	Model          string             `json:"model"`
	Messages       []chatMessage      `json:"messages"`
	MaxTokens      int                `json:"max_tokens"`
	ResponseFormat chatResponseFormat `json:"response_format"`
}

// Analyze sends the email to Groq using English output and returns the parsed analysis result.
func (g *Groq) Analyze(ctx context.Context, email string) (analysis.Result, error) {
	return g.AnalyzeWithLanguage(ctx, email, "en")
}

// AnalyzeWithLanguage sends the email to Groq and requests reasons and advice in the given language.
func (g *Groq) AnalyzeWithLanguage(ctx context.Context, email, language string) (analysis.Result, error) {
	if g == nil {
		return analysis.Result{}, errors.New("groq analyzer is nil")
	}

	userPrompt, err := buildUserPrompt(email)
	if err != nil {
		return analysis.Result{}, err
	}

	payload := groqRequest{
		Model: g.model,
		Messages: []chatMessage{
			{Role: "system", Content: phishingSystemPrompt(language)},
			{Role: "user", Content: userPrompt},
		},
		MaxTokens:      chatMaxTokens,
		ResponseFormat: phishingResponseFormat(),
	}

	return doChatCompletion(ctx, g.client, "groq", g.apiKey, g.model, g.endpoint, payload)
}
