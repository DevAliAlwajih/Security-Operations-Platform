package analysis

import (
	"context"
	"errors"
	"time"

	"securityplatform/internal/emailbatch/emlparse"
	"securityplatform/internal/emailbatch/model"
)

// Combined runs the instant heuristics first, then asks the AI under its own
// budget. The AI budget MUST be shorter than the pipeline's per-file deadline:
// that is what turns "AI is slow/down" into a normal heuristic verdict with a
// note, instead of a file-level timeout error.
type Combined struct {
	H        Heuristics
	AI       model.Analyzer // nil => heuristics only
	AIBudget time.Duration
}

const (
	wHeur = 0.4
	wAI   = 0.6
)

// localOnly is the verdict when no AI ran (not permitted, not configured, or
// unavailable): finding nothing locally is "inconclusive", never
// "no_signs_found" — the platform never presents a local-only check as safe.
func localOnly(h model.Verdict, note string) model.Verdict {
	if h.Label == model.LabelNoSignsFound {
		h.Label = model.LabelInconclusive
	}
	h.Source = note
	return h
}

func (c Combined) Analyze(ctx context.Context, e *emlparse.Email) (model.Verdict, error) {
	h := Score(e)
	if c.AI == nil {
		return localOnly(h, "heuristics"), nil
	}
	actx, cancel := context.WithTimeout(ctx, c.AIBudget)
	defer cancel()

	ai, err := c.AI.Analyze(actx, e)
	if err != nil {
		return localOnly(h, "heuristics (AI unavailable: "+reasonOf(err)+")"), nil
	}
	return merge(h, ai), nil
}

// merge is intentionally simple and explainable:
//   - score is a weighted blend (AI 60%, heuristics 40%);
//   - hard header evidence cannot be fully overruled: if heuristics alone say
//     "phishing", the result is at least "suspicious".
func merge(h, ai model.Verdict) model.Verdict {
	score := wHeur*h.Score + wAI*ai.Score
	label := labelFor(score)
	if h.Label == model.LabelPhishing && label == model.LabelNoSignsFound {
		label = model.LabelSuspicious
	}
	reasons := append([]string{}, h.Reasons...)
	for _, r := range ai.Reasons {
		reasons = append(reasons, "AI: "+r)
	}
	return model.Verdict{Label: label, Score: score, Reasons: reasons, Source: "heuristics+ai"}
}

func labelFor(s float64) model.Label {
	switch {
	case s >= 0.6:
		return model.LabelPhishing
	case s >= 0.3:
		return model.LabelSuspicious
	}
	return model.LabelNoSignsFound
}

func reasonOf(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrBreakerOpen):
		return "provider marked down"
	case errors.Is(err, ErrBadOutput):
		return "unusable answer"
	}
	return "provider error"
}
