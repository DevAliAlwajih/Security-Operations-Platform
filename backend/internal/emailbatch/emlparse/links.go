package emlparse

import (
	"html"
	"net/url"
	"regexp"
	"strings"
)

// Link is one <a href> found in an HTML body. Mismatch is true when the
// visible text looks like a URL/domain that differs from where href points,
// the classic "click paypal.com -> goes to evil.ru" trick.
type Link struct {
	Href     string `json:"href"`
	Text     string `json:"text"`
	HrefHost string `json:"hrefHost"`
	TextHost string `json:"textHost,omitempty"`
	Mismatch bool   `json:"mismatch"`
	IPHost   bool   `json:"ipHost"`
}

var (
	anchorRe = regexp.MustCompile(`(?is)<a\b([^>]*)>(.*?)</a\s*>`)
	attrRe   = regexp.MustCompile(`(?is)([a-z\-]+)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))`)
	tagRe    = regexp.MustCompile(`(?s)<[^>]*>`)
	hostRe   = regexp.MustCompile(`(?i)^(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[:/?#]|$)`)
	ipRe     = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
)

// ExtractLinks never renders or fetches anything: it only reads text.
// maxLinks bounds work done on adversarial HTML.
func ExtractLinks(htmlBody string, maxLinks int) []Link {
	var out []Link
	for _, m := range anchorRe.FindAllStringSubmatch(htmlBody, maxLinks) {
		href := ""
		for _, a := range attrRe.FindAllStringSubmatch(m[1], 20) {
			if strings.EqualFold(a[1], "href") {
				href = firstNonEmpty(a[3], a[4], a[5])
				break
			}
		}
		href = strings.TrimSpace(html.UnescapeString(href))
		if href == "" || strings.HasPrefix(strings.ToLower(href), "mailto:") {
			continue
		}
		text := strings.TrimSpace(html.UnescapeString(tagRe.ReplaceAllString(m[2], "")))
		if len(text) > 300 {
			text = text[:300]
		}
		l := Link{Href: truncate(href, 500), Text: text}
		l.HrefHost = hostOf(href)
		l.IPHost = ipRe.MatchString(l.HrefHost)
		if tm := hostRe.FindStringSubmatch(strings.TrimSpace(text)); tm != nil {
			l.TextHost = strings.ToLower(tm[1])
			l.Mismatch = l.HrefHost != "" && !sameSite(l.TextHost, l.HrefHost)
		}
		out = append(out, l)
	}
	return out
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// sameSite treats a.example.com and example.com as the same site.
func sameSite(a, b string) bool {
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
