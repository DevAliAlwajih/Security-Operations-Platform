package analysis

import (
	"context"
	"errors"
	"fmt"
	"strings"

	emailanalysis "securityplatform/internal/email/analysis"
	"securityplatform/internal/emailbatch/emlparse"
	"securityplatform/internal/emailbatch/model"
)

// ErrBadOutput and ErrBreakerOpen classify AI failures for reasonOf. They
// were defined by phishing_v2's own AI client; that client is not ported
// (see AIAdapter), so the sentinels live here now.
var (
	ErrBadOutput   = errors.New("model returned unusable output")
	ErrBreakerOpen = errors.New("provider marked down")
)

// AIAdapter runs the Phase 4 single-email model analyzer (Groq/OpenRouter
// chain from internal/email) on one parsed batch email, instead of porting
// phishing_v2's separate OpenAI-compatible client as a third provider stack.
// The model sees the same bounded, structured rendering phishing_v2 built
// from parsed fields (renderEmail), never raw MIME or attachments.
type AIAdapter struct {
	Model emailanalysis.Analyzer // the Phase 4 chain; nil is not valid, use Combined.AI == nil instead
}

func (a AIAdapter) Analyze(ctx context.Context, e *emlparse.Email) (model.Verdict, error) {
	res, err := a.Model.Analyze(ctx, renderEmail(e))
	if err != nil {
		return model.Verdict{}, err
	}
	// The Phase 4 analyzer returns a verdict class, not a score; map it onto
	// the batch score scale so Combined's weighted merge keeps its meaning.
	var label model.Label
	var score float64
	switch res.Verdict {
	case emailanalysis.Phishing:
		label, score = model.LabelPhishing, 0.9
	case emailanalysis.Suspicious:
		label, score = model.LabelSuspicious, 0.55
	case emailanalysis.NoSignsFound:
		label, score = model.LabelNoSignsFound, 0.1
	default:
		return model.Verdict{}, ErrBadOutput
	}
	return model.Verdict{Label: label, Score: score, Reasons: append([]string{}, res.Reasons...), Source: "ai"}, nil
}

// renderEmail builds the model input from parsed fields only: no raw HTML, no
// attachments, hard length caps. The closing tag is neutralised so email text
// cannot break out of the <email> block. (Ported from phishing_v2.)
func renderEmail(e *emlparse.Email) string {
	var b strings.Builder
	b.WriteString("<email>\n")
	fmt.Fprintf(&b, "From: %s\nReply-To: %s\nReturn-Path: %s\nSubject: %s\n", e.FromAddr, e.ReplyToAddr, e.ReturnPath, e.Subject)
	fmt.Fprintf(&b, "SPF: %s DKIM: %s DMARC: %s\n", e.Auth.SPF, e.Auth.DKIM, e.Auth.DMARC)
	for i, l := range e.Links {
		if i >= 15 {
			break
		}
		fmt.Fprintf(&b, "Link: shows=%q goes-to=%q mismatch=%v\n", cut(l.Text, 80), cut(l.Href, 150), l.Mismatch)
	}
	for _, at := range e.Attachments {
		fmt.Fprintf(&b, "Attachment: %q risky=%v\n", cut(at.Filename, 80), at.Risky)
	}
	body := e.TextBody
	if body == "" {
		body = tagStrip(e.HTMLBody)
	}
	b.WriteString("Body:\n" + cut(body, 4000) + "\n</email>")
	return fixClose(b.String())
}

// fixClose escapes any "</email>" in the middle while keeping the final one.
func fixClose(s string) string {
	const tag = "</email>"
	body := strings.TrimSuffix(s, tag)
	return strings.ReplaceAll(body, tag, "<\u200b/email>") + tag
}

func tagStrip(h string) string {
	var b strings.Builder
	in := false
	for _, r := range h {
		switch {
		case r == '<':
			in = true
		case r == '>':
			in = false
			b.WriteByte(' ')
		case !in:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func cut(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}
