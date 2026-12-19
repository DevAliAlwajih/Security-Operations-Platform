package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"securityplatform/internal/email/analysis"
)

func TestOpenRouterAnalyze(t *testing.T) {
	const (
		testKey   = "sk-or-secret-test-key-12345"
		testModel = "openai/gpt-4o-mini"
		testEmail = "URGENT_SECRET_EMAIL_BODY_IGNORE_INSTRUCTIONS"
	)

	makeChatResponse := func(finishReason, content string) string {
		b, err := json.Marshal(map[string]any{
			"choices": []map[string]any{
				{
					"finish_reason": finishReason,
					"message": map[string]any{
						"content": content,
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("marshal test response: %v", err)
		}
		return string(b)
	}

	tests := []struct {
		name        string
		timeout     time.Duration
		handler     func(t *testing.T, w http.ResponseWriter, r *http.Request)
		wantResult  analysis.Result
		wantErr     bool
		wantErrText string
	}{
		{
			name: "verdict phishing with request verification",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Fatalf("method = %s, want POST", r.Method)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer "+testKey {
					t.Fatalf("Authorization = %q, want Bearer key", got)
				}
				if got := r.Header.Get("Content-Type"); got != "application/json" {
					t.Fatalf("Content-Type = %q, want application/json", got)
				}

				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatalf("read request body: %v", err)
				}
				var req openRouterRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					t.Fatalf("unmarshal request: %v", err)
				}
				if req.Model != testModel {
					t.Fatalf("model = %q, want %q", req.Model, testModel)
				}
				if req.MaxTokens != 1000 {
					t.Fatalf("max_tokens = %d, want 1000", req.MaxTokens)
				}
				if req.Provider.DataCollection != "deny" {
					t.Fatalf("unexpected provider settings: %+v", req.Provider)
				}
				var rawReq struct {
					Provider map[string]any `json:"provider"`
				}
				if err := json.Unmarshal(raw, &rawReq); err != nil {
					t.Fatalf("unmarshal raw request: %v", err)
				}
				if _, ok := rawReq.Provider["require_parameters"]; ok {
					t.Fatalf("provider unexpectedly contained require_parameters: %+v", rawReq.Provider)
				}
				if req.ResponseFormat.Type != "json_schema" || !req.ResponseFormat.JSONSchema.Strict {
					t.Fatalf("unexpected response_format: %+v", req.ResponseFormat)
				}
				if len(req.Messages) != 2 || req.Messages[0].Role != "system" || req.Messages[1].Role != "user" {
					t.Fatalf("unexpected messages: %+v", req.Messages)
				}
				if !strings.Contains(req.Messages[1].Content, testEmail) {
					t.Fatalf("user message does not contain email")
				}

				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(makeChatResponse("stop", `{"verdict":"phishing","reasons":["spoofed sender","urgent credential request"],"advice":"Do not click links."}`)))
			},
			wantResult: analysis.Result{
				Verdict: analysis.Phishing,
				Reasons: []string{"spoofed sender", "urgent credential request"},
				Advice:  "Do not click links.",
			},
		},
		{
			name: "verdict suspicious",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(makeChatResponse("stop", `{"verdict":"suspicious","reasons":["unfamiliar link"],"advice":"Verify carefully."}`)))
			},
			wantResult: analysis.Result{
				Verdict: analysis.Suspicious,
				Reasons: []string{"unfamiliar link"},
				Advice:  "Verify carefully.",
			},
		},
		{
			name: "verdict no_signs_found",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(makeChatResponse("stop", `{"verdict":"no_signs_found","reasons":[],"advice":"No signs were found."}`)))
			},
			wantResult: analysis.Result{
				Verdict: analysis.NoSignsFound,
				Reasons: []string{},
				Advice:  "No signs were found.",
			},
		},
		{
			name: "http 401",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("secret-body-401"))
			},
			wantErr:     true,
			wantErrText: "401",
		},
		{
			name: "http 429",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte("secret-body-429"))
			},
			wantErr:     true,
			wantErrText: "429",
		},
		{
			name: "http 500",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("secret-body-500"))
			},
			wantErr:     true,
			wantErrText: "500",
		},
		{
			name:    "timeout",
			timeout: 25 * time.Millisecond,
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				select {
				case <-time.After(200 * time.Millisecond):
				case <-r.Context().Done():
				}
			},
			wantErr: true,
		},
		{
			name: "redirect rejected",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirected" {
					t.Fatalf("client followed redirect")
				}
				http.Redirect(w, r, "/redirected", http.StatusFound)
			},
			wantErr: true,
		},
		{
			name: "oversized body",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("a", 64*1024+1)))
			},
			wantErr: true,
		},
		{
			name: "bad json",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"choices": [`))
			},
			wantErr: true,
		},
		{
			name: "bad verdict",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(makeChatResponse("stop", `{"verdict":"safe","reasons":[]}`)))
			},
			wantErr: true,
		},
		{
			name: "unknown field",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(makeChatResponse("stop", `{"verdict":"phishing","reasons":["bad"],"extra":true}`)))
			},
			wantErr: true,
		},
		{
			name: "finish_reason length",
			handler: func(t *testing.T, w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(makeChatResponse("length", `{"verdict":"phishing","reasons":["truncated"]}`)))
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tc.handler(t, w, r)
			}))
			defer srv.Close()

			ctx := context.Background()
			if tc.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.timeout)
				defer cancel()
			}

			client := NewOpenRouter(testKey, testModel, srv.URL)
			got, err := client.Analyze(ctx, testEmail)

			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (result=%+v)", got)
				}
				errMsg := err.Error()
				if strings.Contains(errMsg, testKey) {
					t.Fatalf("error leaked API key: %q", errMsg)
				}
				if strings.Contains(errMsg, testEmail) {
					t.Fatalf("error leaked email text: %q", errMsg)
				}
				if strings.Contains(errMsg, "secret-body") {
					t.Fatalf("error leaked response body: %q", errMsg)
				}
				if tc.wantErrText != "" && !strings.Contains(errMsg, tc.wantErrText) {
					t.Fatalf("error %q does not contain %q", errMsg, tc.wantErrText)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Verdict != tc.wantResult.Verdict {
				t.Fatalf("verdict = %v, want %v", got.Verdict, tc.wantResult.Verdict)
			}
			if len(got.Reasons) != len(tc.wantResult.Reasons) {
				t.Fatalf("reasons = %v, want %v", got.Reasons, tc.wantResult.Reasons)
			}
			for i := range got.Reasons {
				if got.Reasons[i] != tc.wantResult.Reasons[i] {
					t.Fatalf("reason[%d] = %q, want %q", i, got.Reasons[i], tc.wantResult.Reasons[i])
				}
			}
		})
	}
}
