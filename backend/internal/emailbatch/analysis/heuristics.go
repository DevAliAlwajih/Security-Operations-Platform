// Package analysis holds analyzers. Heuristics are deterministic, offline and
// instant; Day 2 adds an AI analyzer and combines the two.
package analysis

import (
	"context"
	"fmt"
	"strings"

	"securityplatform/internal/emailbatch/emlparse"
	"securityplatform/internal/emailbatch/model"
)

// Heuristics scores structural red flags. Each rule adds weight; the final
// score is capped at 1. Rules are explainable on purpose: every point of
// score maps to a human-readable reason shown in the UI.
type Heuristics struct{}

func (Heuristics) Analyze(_ context.Context, e *emlparse.Email) (model.Verdict, error) {
	return Score(e), nil
}

func Score(e *emlparse.Email) model.Verdict {
	var s float64
	var why []string
	add := func(w float64, format string, a ...any) {
		s += w
		why = append(why, fmt.Sprintf(format, a...))
	}
	if strings.TrimSpace(e.FromAddr) == "" {
		add(0.30, "missing or unparseable From header")
	}

	replyToDomain := domainOf(e.ReplyToAddr)
	returnPathDomain := domainOf(e.ReturnPath)

	// A shared Reply-To and Return-Path domain may indicate
	// normal mailing-list routing. Avoid counting the same
	// routing deviation twice.
	sharedRoutingDomain := replyToDomain != "" &&
		returnPathDomain != "" &&
		replyToDomain == returnPathDomain &&
		replyToDomain != e.FromDomain

	if e.ReplyToAddr != "" &&
		replyToDomain != e.FromDomain &&
		!sharedRoutingDomain {
		add(0.25, "Reply-To domain (%s) differs from From domain (%s)",
			replyToDomain, e.FromDomain)
	}

	if e.ReturnPath != "" && returnPathDomain != e.FromDomain {
		add(0.10, "Return-Path domain (%s) differs from From domain",
			returnPathDomain)
	}

	if e.Auth.SPF == "fail" || e.Auth.SPF == "softfail" {
		add(0.20, "SPF %s", e.Auth.SPF)
	}
	if e.Auth.DKIM == "fail" {
		add(0.15, "DKIM fail")
	}
	if e.Auth.DMARC == "fail" {
		add(0.20, "DMARC fail")
	}
	mism, ip := 0, 0
	for _, l := range e.Links {
		if l.Mismatch {
			mism++
		}
		if l.IPHost {
			ip++
		}
	}
	if mism > 0 {
		add(0.35, "%d link(s) show one domain but point to another", mism)
	}
	if ip > 0 {
		add(0.20, "%d link(s) point to a raw IP address", ip)
	}
	for _, a := range e.Attachments {
		if a.Risky {
			add(0.25, "risky attachment %q", a.Filename)
			break
		}
	}
	if e.Auth.SPF == "" && e.Auth.DKIM == "" && e.Auth.DMARC == "" {
		add(0.05, "no authentication results present")
	}
	if len(why) == 0 {
		why = append(why, "no structural red flags found")
	}

	if s > 1 {
		s = 1
	}
	label := model.LabelNoSignsFound
	switch {
	case s >= 0.6:
		label = model.LabelPhishing
	case s >= 0.3:
		label = model.LabelSuspicious
	}
	return model.Verdict{Label: label, Score: s, Reasons: why, Source: "heuristics"}
}

func domainOf(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return addr[i+1:]
	}
	return ""
}
