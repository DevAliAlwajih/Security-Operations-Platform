// Package model holds the types shared by the pipeline, API and analyzers.
package model

import (
	"context"
	"time"

	"securityplatform/internal/emailbatch/emlparse"
)

type Label string

const (
	LabelNoSignsFound Label = "no_signs_found"
	LabelInconclusive Label = "inconclusive" // local checks only: never presented as safe
	LabelSuspicious   Label = "suspicious"
	LabelPhishing     Label = "phishing"
)

type Verdict struct {
	Label   Label    `json:"label"`
	Score   float64  `json:"score"` // 0..1, higher = more likely phishing
	Reasons []string `json:"reasons"`
	Source  string   `json:"source"` // "heuristics", "ai", "heuristics+ai", ...
}

// Analyzer decides on one parsed email. Implementations MUST honour ctx
// cancellation; the pipeline enforces a per-file deadline through it.
type Analyzer interface {
	Analyze(ctx context.Context, e *emlparse.Email) (Verdict, error)
}

type Status string

const (
	StatusQueued  Status = "queued"
	StatusRunning Status = "running"
	StatusDone    Status = "done"
	StatusError   Status = "error"
)

// Event is one line of the SSE stream (see README "Streaming contract").
type Event struct {
	Seq      int       `json:"seq"`
	Type     string    `json:"type"` // batch_started | file_started | file_result | batch_done
	Index    int       `json:"index"`
	Filename string    `json:"filename,omitempty"`
	Status   Status    `json:"status,omitempty"`
	Verdict  *Verdict  `json:"verdict,omitempty"`
	Summary  *Summary  `json:"summary,omitempty"`
	Error    string    `json:"error,omitempty"`
	Total    int       `json:"total,omitempty"`
	Counts   *Counts   `json:"counts,omitempty"`
	At       time.Time `json:"at"`
	Elapsed  int64     `json:"elapsedMs,omitempty"`
}

// Summary is the safe-to-display slice of the parsed email.
type Summary struct {
	From        string `json:"from"`
	ReplyTo     string `json:"replyTo,omitempty"`
	Subject     string `json:"subject"`
	SPF         string `json:"spf,omitempty"`
	DKIM        string `json:"dkim,omitempty"`
	DMARC       string `json:"dmarc,omitempty"`
	LinkCount   int    `json:"linkCount"`
	Mismatches  int    `json:"linkMismatches"`
	Attachments int    `json:"attachments"`
}

type Counts struct {
	Done    int `json:"done"`
	Errored int `json:"errored"`
}
