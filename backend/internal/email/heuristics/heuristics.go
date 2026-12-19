// Package heuristics runs local checks that prompt injection cannot influence.
package heuristics

import (
	"context"
	"net"
	"net/url"
	"regexp"
	"strings"

	"securityplatform/internal/email/analysis"
)

const (
	ReasonIPLink   = "A link points to an IP address instead of a domain name"
	ReasonUserLink = "A link uses '@', which can hide its real destination"
)

var linkPattern = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"']+`)

type Analyzer struct{}

// Analyze inspects links as text only. It never opens them (SSRF risk).
func (Analyzer) Analyze(_ context.Context, email string) (analysis.Result, error) {
	var hasIP, hasUser bool

	for _, raw := range linkPattern.FindAllString(email, -1) {
		u, err := url.Parse(strings.TrimRight(raw, ".,;:!?)"))
		if err != nil {
			continue
		}
		if net.ParseIP(u.Hostname()) != nil {
			hasIP = true
		}
		if u.User != nil {
			hasUser = true
		}
	}

	res := analysis.Result{Verdict: analysis.NoSignsFound}
	if hasIP {
		res.Reasons = append(res.Reasons, ReasonIPLink)
	}
	if hasUser {
		res.Reasons = append(res.Reasons, ReasonUserLink)
	}
	if len(res.Reasons) > 0 {
		res.Verdict = analysis.Suspicious
	}
	return res, nil
}
