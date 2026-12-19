package llm

import (
	"context"
	"errors"
	"net/http"

	"securityplatform/internal/email/analysis"
)

// OpenRouter implements analysis.Analyzer using an OpenAI-compatible chat completions endpoint.
type OpenRouter struct {
	apiKey   string
	model    string
	endpoint string
	client   *http.Client
}

// NewOpenRouter creates an OpenRouter analyzer for the given API key, model, and endpoint.
func NewOpenRouter(apiKey, model, endpoint string) *OpenRouter {
	return &OpenRouter{
		apiKey:   apiKey,
		model:    model,
		endpoint: endpoint,
		client:   newNoRedirectClient(),
	}
}

type openRouterRequest struct {
	Model          string             `json:"model"`
	Messages       []chatMessage      `json:"messages"`
	MaxTokens      int                `json:"max_tokens"`
	ResponseFormat chatResponseFormat `json:"response_format"`
	Provider       openRouterProvider `json:"provider"`
}

type openRouterProvider struct {
	DataCollection string `json:"data_collection"`
}

// Analyze sends the email to OpenRouter using English output and returns the parsed analysis result.
func (o *OpenRouter) Analyze(ctx context.Context, email string) (analysis.Result, error) {
	return o.AnalyzeWithLanguage(ctx, email, "en")
}

// AnalyzeWithLanguage sends the email to OpenRouter and requests reasons and advice in the given language.
func (o *OpenRouter) AnalyzeWithLanguage(ctx context.Context, email, language string) (analysis.Result, error) {
	if o == nil {
		return analysis.Result{}, errors.New("openrouter analyzer is nil")
	}

	userPrompt, err := buildUserPrompt(email)
	if err != nil {
		return analysis.Result{}, err
	}

	payload := openRouterRequest{
		Model: o.model,
		Messages: []chatMessage{
			{Role: "system", Content: phishingSystemPrompt(language)},
			{Role: "user", Content: userPrompt},
		},
		MaxTokens:      chatMaxTokens,
		ResponseFormat: phishingResponseFormat(),
		Provider: openRouterProvider{
			DataCollection: "deny",
		},
	}

	return doChatCompletion(ctx, o.client, "openrouter", o.apiKey, o.model, o.endpoint, payload)
}
