// Package emlparse turns raw .eml bytes into a structured, bounded Email.
//
// Security stance: the input is hostile. Everything here is bounded (size,
// MIME depth, part count, header count, link count), nothing is executed,
// rendered or fetched, attachments are only measured (never stored), and any
// limit that trips is reported as a Warning instead of panicking or hanging.
package emlparse

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"path/filepath"
	"regexp"
	"strings"
)

type Limits struct {
	MaxBytes     int // raw input size
	MaxDepth     int // nested multipart depth
	MaxParts     int // total MIME parts visited
	MaxBodyBytes int // decoded bytes kept per body part
	MaxLinks     int
}

var DefaultLimits = Limits{
	MaxBytes:     2 << 20, // 2 MiB per file
	MaxDepth:     5,
	MaxParts:     50,
	MaxBodyBytes: 256 << 10,
	MaxLinks:     200,
}

var ErrTooLarge = errors.New("eml exceeds size limit")
var ErrNotEmail = errors.New("not a parseable RFC 5322 message")

type Attachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	Size        int    `json:"size"`
	Risky       bool   `json:"risky"` // executable / script / macro-capable extension
}

type AuthResults struct {
	SPF   string `json:"spf,omitempty"` // pass|fail|softfail|neutral|none|...
	DKIM  string `json:"dkim,omitempty"`
	DMARC string `json:"dmarc,omitempty"`
}

type Email struct {
	From        string       `json:"from"`
	FromAddr    string       `json:"fromAddr"`
	FromDomain  string       `json:"fromDomain"`
	ReplyToAddr string       `json:"replyToAddr,omitempty"`
	ReturnPath  string       `json:"returnPath,omitempty"`
	Subject     string       `json:"subject"`
	MessageID   string       `json:"messageId,omitempty"`
	Received    int          `json:"receivedHops"`
	Auth        AuthResults  `json:"auth"`
	TextBody    string       `json:"-"`
	HTMLBody    string       `json:"-"`
	Links       []Link       `json:"links"`
	Attachments []Attachment `json:"attachments"`
	Warnings    []string     `json:"warnings,omitempty"`
}

var (
	spfRe    = regexp.MustCompile(`(?i)\bspf=(\w+)`)
	dkimRe   = regexp.MustCompile(`(?i)\bdkim=(\w+)`)
	dmarcRe  = regexp.MustCompile(`(?i)\bdmarc=(\w+)`)
	riskyExt = map[string]bool{
		".exe": true, ".scr": true, ".bat": true, ".cmd": true, ".com": true, ".js": true,
		".vbs": true, ".jar": true, ".ps1": true, ".lnk": true, ".iso": true, ".img": true,
		".html": true, ".htm": true, ".docm": true, ".xlsm": true, ".pptm": true, ".hta": true,
	}
)

// Parse reads at most lim.MaxBytes from r.
func Parse(r io.Reader, lim Limits) (*Email, error) {
	raw, err := io.ReadAll(io.LimitReader(r, int64(lim.MaxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > lim.MaxBytes {
		return nil, ErrTooLarge
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotEmail, err)
	}
	e := &Email{}
	dec := new(mime.WordDecoder)
	h := msg.Header

	e.Subject = clean(decodeWords(dec, h.Get("Subject")), 300)
	e.MessageID = clean(h.Get("Message-Id"), 200)
	e.Received = len(h["Received"])
	e.ReturnPath = addrOnly(h.Get("Return-Path"))
	e.ReplyToAddr = addrOnly(h.Get("Reply-To"))
	e.From = clean(decodeWords(dec, h.Get("From")), 300)
	e.FromAddr = addrOnly(h.Get("From"))
	e.FromDomain = domainOf(e.FromAddr)

	authHdr := strings.Join(h["Authentication-Results"], " ") + " " + strings.Join(h["Received-Spf"], " ")
	e.Auth.SPF = lower1(spfRe, authHdr)
	e.Auth.DKIM = lower1(dkimRe, authHdr)
	e.Auth.DMARC = lower1(dmarcRe, authHdr)

	if e.FromAddr == "" {
		e.Warnings = append(e.Warnings, "missing or unparseable From header")
	}

	st := &walkState{lim: lim, e: e}
	st.walk(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"),
		msg.Header.Get("Content-Disposition"), msg.Body, 0)

	if e.HTMLBody != "" {
		e.Links = ExtractLinks(e.HTMLBody, lim.MaxLinks)
	}
	return e, nil
}

type walkState struct {
	lim   Limits
	e     *Email
	parts int
}

func (s *walkState) walk(ctype, cte, disp string, body io.Reader, depth int) {
	s.parts++
	if s.parts > s.lim.MaxParts {
		s.warnOnce("too many MIME parts; remainder ignored")
		return
	}
	mt, params, err := mime.ParseMediaType(ctype)
	if err != nil || mt == "" {
		mt, params = "text/plain", map[string]string{}
	}

	if strings.HasPrefix(mt, "multipart/") {
		if depth >= s.lim.MaxDepth {
			s.warnOnce("MIME nesting too deep; remainder ignored")
			return
		}
		b := params["boundary"]
		if b == "" {
			s.warnOnce("multipart without boundary")
			return
		}
		mr := multipart.NewReader(body, b)
		for {
			p, err := mr.NextRawPart()
			if err != nil {
				return
			}
			s.walk(p.Header.Get("Content-Type"), p.Header.Get("Content-Transfer-Encoding"),
				p.Header.Get("Content-Disposition"), p, depth+1)
			if s.parts > s.lim.MaxParts {
				return
			}
		}
	}

	dmt, dparams, _ := mime.ParseMediaType(disp)
	filename := firstNonEmpty2(dparams["filename"], params["name"])
	isAttachment := dmt == "attachment" || filename != ""

	reader := decodeCTE(cte, body)
	if isAttachment || !(mt == "text/plain" || mt == "text/html") {
		n, _ := io.Copy(io.Discard, io.LimitReader(reader, 50<<20))
		if len(s.e.Attachments) < 50 {
			fn := clean(decodeWords(new(mime.WordDecoder), filename), 200)
			s.e.Attachments = append(s.e.Attachments, Attachment{
				Filename: fn, ContentType: mt, Size: int(n), Risky: isRisky(fn),
			})
		}
		return
	}

	data, _ := io.ReadAll(io.LimitReader(reader, int64(s.lim.MaxBodyBytes)+1))
	if len(data) > s.lim.MaxBodyBytes {
		data = data[:s.lim.MaxBodyBytes]
		s.warnOnce("body truncated at size limit")
	}
	text := toUTF8(data, params["charset"])
	if mt == "text/html" {
		s.e.HTMLBody += text
	} else {
		s.e.TextBody += text
	}
}

func (s *walkState) warnOnce(w string) {
	for _, x := range s.e.Warnings {
		if x == w {
			return
		}
	}
	s.e.Warnings = append(s.e.Warnings, w)
}

func decodeCTE(cte string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &stripNL{r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// stripNL drops CR/LF/space so base64 decoding tolerates wrapped lines.
type stripNL struct{ r io.Reader }

func (s *stripNL) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	j := 0
	for i := 0; i < n; i++ {
		if c := p[i]; c != '\r' && c != '\n' && c != ' ' && c != '\t' {
			p[j] = c
			j++
		}
	}
	return j, err
}

func toUTF8(b []byte, charset string) string {
	switch strings.ToLower(charset) {
	case "iso-8859-1", "latin1", "windows-1252", "us-ascii", "ascii":
		rs := make([]rune, len(b))
		for i, c := range b {
			rs[i] = rune(c)
		}
		return string(rs)
	}
	return strings.ToValidUTF8(string(b), "�")
}

func decodeWords(d *mime.WordDecoder, s string) string {
	if out, err := d.DecodeHeader(s); err == nil {
		return out
	}
	return s
}

func addrOnly(v string) string {
	if v == "" {
		return ""
	}
	if a, err := mail.ParseAddress(v); err == nil {
		return strings.ToLower(a.Address)
	}
	v = strings.Trim(strings.TrimSpace(v), "<>")
	if strings.Contains(v, "@") && len(v) < 255 {
		return strings.ToLower(v)
	}
	return ""
}

func domainOf(addr string) string {
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return addr[i+1:]
	}
	return ""
}

func lower1(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

func isRisky(name string) bool {
	n := strings.ToLower(name)
	if riskyExt[filepath.Ext(n)] {
		return true
	}
	// double extension like invoice.pdf.exe
	parts := strings.Split(n, ".")
	return len(parts) > 2 && riskyExt["."+parts[len(parts)-1]]
}

// clean strips control characters (log/header injection) and caps length.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
	}
	return strings.ToValidUTF8(s, "�")
}

func firstNonEmpty2(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
