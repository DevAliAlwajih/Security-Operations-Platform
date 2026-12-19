package analysis

import (
	"errors"
	"fmt"
	"slices"
)

// ErrUnavailable means that no trustworthy verdict can be given.
// The HTTP layer maps it to 503.
var ErrUnavailable = errors.New("analysis unavailable")

var errInvalidVerdict = errors.New("model returned an invalid verdict")

// Combine merges the local rules result with the model result.
//
// The higher severity always wins, so the model can never lower a warning
// raised by the rules. If the model fails, a risk found by the rules is
// still reported (partial = true). Otherwise Combine returns ErrUnavailable,
// because "nothing found by the rules" does not mean the email is safe.
func Combine(rules, model Result, modelErr error) (res Result, partial bool, err error) {
	if modelErr == nil && !isValid(model.Verdict) {
		modelErr = errInvalidVerdict
	}

	if modelErr != nil {
		if rules.Verdict >= Suspicious {
			res = Result{Verdict: rules.Verdict, Reasons: slices.Clone(rules.Reasons)}
			return res, true, nil
		}
		return Result{}, false, fmt.Errorf("%w: %w", ErrUnavailable, modelErr)
	}

	res = Result{
		Verdict: max(rules.Verdict, model.Verdict),
		Reasons: slices.Concat(rules.Reasons, model.Reasons),
		Advice:  model.Advice,
	}
	return res, false, nil
}

// isValid reports whether v is a real verdict that an analyzer may return.
func isValid(v Verdict) bool {
	return v >= NoSignsFound && v <= Phishing
}
