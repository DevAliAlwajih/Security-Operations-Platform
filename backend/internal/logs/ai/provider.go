package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxResponseBytes = 1 << 20

// Request is what a provider receives: fixed system text plus the masked question. Nothing else.
type Request struct {
	System    string
	User      string
	MaxTokens int
}

// Response is the provider's raw text plus usage if reported (0 = unknown).
type Response struct {
	Text      string
	TokensIn  int
	TokensOut int
}

// Provider is one LLM backend.
type Provider interface {
	Name() string
	Complete(ctx context.Context, r Request) (Response, error)
}

// CallError describes a failed provider call.
type CallError struct {
	Provider string
	Status   int    // HTTP status, 0 for transport errors
	Sent     bool   // the request may have been processed upstream (tokens may be spent)
	Err      error  // underlying cause
	Detail   string // short, sanitised message from the provider's error body (e.g. "model not found")
}

func (e *CallError) Error() string {
	if e.Status != 0 {
		if e.Detail != "" {
			return fmt.Sprintf("%s: HTTP %d (%s)", e.Provider, e.Status, e.Detail)
		}
		return fmt.Sprintf("%s: HTTP %d", e.Provider, e.Status)
	}
	return fmt.Sprintf("%s: %v", e.Provider, e.Err)
}
func (e *CallError) Unwrap() error { return e.Err }

func doJSON(ctx context.Context, c *http.Client, name, url string, headers map[string]string, body any, out any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return &CallError{Provider: name, Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return &CallError{Provider: name, Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		// Redact: transport errors can embed the URL; keep only the cause category.
		return &CallError{Provider: name, Sent: true, Err: fmt.Errorf("transport error: %s", redactErr(err))}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return &CallError{Provider: name, Sent: true, Err: fmt.Errorf("read body: %s", redactErr(err))}
	}
	if resp.StatusCode != http.StatusOK {
		return &CallError{Provider: name, Status: resp.StatusCode, Err: fmt.Errorf("HTTP %d", resp.StatusCode), Detail: errorDetail(data)}
	}
	if len(data) > maxResponseBytes {
		return &CallError{Provider: name, Sent: true, Err: fmt.Errorf("response too large")}
	}
	if err := json.Unmarshal(data, out); err != nil {
		return &CallError{Provider: name, Sent: true, Err: fmt.Errorf("bad response JSON")}
	}
	return nil
}

// errorDetail extracts a short human-readable reason from a provider error body such as
// {"error":{"message":"The model `x` does not exist"}} or {"error":"..."}. It is shown only to the analyst
// (it is the provider's text, not log data), stripped of control characters and truncated.
func errorDetail(data []byte) string {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(data, &e) != nil || len(e.Error) == 0 {
		return ""
	}
	var msg string
	var obj struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(e.Error, &obj) == nil && obj.Message != "" {
		msg = obj.Message
	} else {
		_ = json.Unmarshal(e.Error, &msg)
	}
	msg = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, msg)
	msg = strings.TrimSpace(msg)
	if len(msg) > 160 {
		msg = strings.ToValidUTF8(msg[:160], "") + "…"
	}
	return msg
}

func redactErr(err error) string {
	switch {
	case strings.Contains(err.Error(), "deadline exceeded"), strings.Contains(err.Error(), "timeout"):
		return "timeout"
	case strings.Contains(err.Error(), "canceled"):
		return "canceled"
	}
	return "network"
}

// OpenAICompat talks to any OpenAI-style /chat/completions endpoint (Groq, OpenRouter, ...).
type OpenAICompat struct {
	ProviderName string
	BaseURL      string // e.g. https://api.groq.com/openai/v1
	APIKey       string
	Model        string
	Headers      map[string]string
	JSONMode     bool
	Extra        map[string]any // extra top-level request fields, e.g. reasoning_effort for gpt-oss
	Client       *http.Client
}

func (p *OpenAICompat) Name() string { return p.ProviderName }

func (p *OpenAICompat) Complete(ctx context.Context, r Request) (Response, error) {
	body := map[string]any{
		"model":       p.Model,
		"temperature": 0,
		"max_tokens":  r.MaxTokens,
		"messages": []map[string]string{
			{"role": "system", "content": r.System},
			{"role": "user", "content": r.User},
		},
	}
	if p.JSONMode {
		body["response_format"] = map[string]string{"type": "json_object"}
	}
	for k, v := range p.Extra {
		body[k] = v
	}
	h := map[string]string{"Authorization": "Bearer " + p.APIKey}
	for k, v := range p.Headers {
		h[k] = v
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			Prompt     int `json:"prompt_tokens"`
			Completion int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := doJSON(ctx, p.client(), p.ProviderName, strings.TrimRight(p.BaseURL, "/")+"/chat/completions", h, body, &out); err != nil {
		return Response{}, err
	}
	if len(out.Choices) == 0 || strings.TrimSpace(out.Choices[0].Message.Content) == "" {
		return Response{}, &CallError{Provider: p.ProviderName, Sent: true, Err: fmt.Errorf("empty completion")}
	}
	return Response{Text: out.Choices[0].Message.Content, TokensIn: out.Usage.Prompt, TokensOut: out.Usage.Completion}, nil
}

func (p *OpenAICompat) client() *http.Client {
	if p.Client != nil {
		return p.Client
	}
	return http.DefaultClient
}

// Gemini talks to the Google Generative Language REST API. The key goes in a header, never the URL.
type Gemini struct {
	APIKey  string
	Model   string
	BaseURL string // default https://generativelanguage.googleapis.com/v1beta
	Client  *http.Client
}

func (g *Gemini) Name() string { return "gemini" }

func (g *Gemini) Complete(ctx context.Context, r Request) (Response, error) {
	base := g.BaseURL
	if base == "" {
		base = "https://generativelanguage.googleapis.com/v1beta"
	}
	body := map[string]any{
		"systemInstruction": map[string]any{"parts": []map[string]string{{"text": r.System}}},
		"contents":          []map[string]any{{"role": "user", "parts": []map[string]string{{"text": r.User}}}},
		"generationConfig": map[string]any{
			"temperature": 0, "maxOutputTokens": r.MaxTokens, "responseMimeType": "application/json",
		},
	}
	var out struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		Usage struct {
			Prompt int `json:"promptTokenCount"`
			Cand   int `json:"candidatesTokenCount"`
		} `json:"usageMetadata"`
	}
	c := g.Client
	if c == nil {
		c = http.DefaultClient
	}
	url := strings.TrimRight(base, "/") + "/models/" + g.Model + ":generateContent"
	if err := doJSON(ctx, c, "gemini", url, map[string]string{"x-goog-api-key": g.APIKey}, body, &out); err != nil {
		return Response{}, err
	}
	var sb strings.Builder
	if len(out.Candidates) > 0 {
		for _, p := range out.Candidates[0].Content.Parts {
			sb.WriteString(p.Text)
		}
	}
	if strings.TrimSpace(sb.String()) == "" {
		return Response{}, &CallError{Provider: "gemini", Sent: true, Err: fmt.Errorf("empty completion")}
	}
	return Response{Text: sb.String(), TokensIn: out.Usage.Prompt, TokensOut: out.Usage.Cand}, nil
}

// FromEnv builds providers from environment variables, in AI_PROVIDER_ORDER (default groq,gemini,openrouter).
// Providers without an API key are skipped. Models are overridable via *_MODEL.
func FromEnv(getenv func(string) string, client *http.Client) []Provider {
	order := strings.Split(strings.ToLower(orDefault(getenv("AI_PROVIDER_ORDER"), "groq,gemini,openrouter")), ",")
	var out []Provider
	for _, name := range order {
		switch strings.TrimSpace(name) {
		case "groq":
			if k := getenv("GROQ_API_KEY"); k != "" {
				out = append(out, &OpenAICompat{ProviderName: "groq", BaseURL: "https://api.groq.com/openai/v1", APIKey: k,
					Model: orDefault(getenv("GROQ_MODEL"), "openai/gpt-oss-120b"), JSONMode: true, Client: client, Extra: groqExtra(orDefault(getenv("GROQ_MODEL"), "openai/gpt-oss-120b"))})
			}
		case "gemini":
			if k := getenv("GEMINI_API_KEY"); k != "" {
				out = append(out, &Gemini{APIKey: k, Model: orDefault(getenv("GEMINI_MODEL"), "gemini-3.5-flash-lite"), Client: client})
			}
		case "openrouter":
			if k := getenv("OPENROUTER_API_KEY"); k != "" {
				out = append(out, &OpenAICompat{ProviderName: "openrouter", BaseURL: "https://openrouter.ai/api/v1", APIKey: k,
					Model: orDefault(getenv("OPENROUTER_MODEL"), "google/gemma-4-26b-a4b-it:free"), JSONMode: true, Client: client,
					Headers: map[string]string{"X-Title": "LogSentinel"}})
			}
		}
	}
	return out
}

func orDefault(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return strings.TrimSpace(s)
}

// groqExtra keeps reasoning models (gpt-oss) from spending the whole output budget on hidden reasoning.
func groqExtra(model string) map[string]any {
	if strings.HasPrefix(model, "openai/gpt-oss") {
		return map[string]any{"reasoning_effort": "low"}
	}
	return nil
}

// WarmUp opens (and pools) a TLS connection to every configured provider host in the background, so the first
// real question does not pay a cold TCP+TLS handshake. It sends no key and no data: just a bodiless HEAD request.
func WarmUp(ctx context.Context, c *http.Client, ps []Provider) {
	for _, p := range ps {
		var u string
		switch v := p.(type) {
		case *OpenAICompat:
			u = v.BaseURL
		case *Gemini:
			u = v.BaseURL
			if u == "" {
				u = "https://generativelanguage.googleapis.com/v1beta"
			}
		}
		if u == "" {
			continue
		}
		go func(u string) {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(cctx, http.MethodHead, u, nil)
			if err != nil {
				return
			}
			if resp, err := c.Do(req); err == nil {
				resp.Body.Close()
			}
		}(u)
	}
}
