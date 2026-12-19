package emlparse

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const phish = "From: \"PayPal Support\" <service@paypa1-secure.example>\r\n" +
	"Reply-To: collect@evil.example\r\n" +
	"Return-Path: <bounce@other.example>\r\n" +
	"Subject: =?UTF-8?B?VXJnZW50OiBWZXJpZnk=?=\r\n" +
	"Authentication-Results: mx.example; spf=fail smtp.mailfrom=other.example; dkim=none; dmarc=fail\r\n" +
	"Received: from a by b\r\nReceived: from c by d\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=XX\r\n\r\n" +
	"--XX\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
	"<p>Please <a href=3D\"http://203.0.113.9/login\">https://paypal.com/verify</a> now</p>\r\n" +
	"--XX\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n" +
	"Content-Transfer-Encoding: base64\r\n\r\nSGVsbG8=\r\n--XX--\r\n"

func TestParsePhish(t *testing.T) {
	e, err := Parse(strings.NewReader(phish), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if e.FromDomain != "paypa1-secure.example" || e.ReplyToAddr != "collect@evil.example" {
		t.Fatalf("addresses: %+v", e)
	}
	if e.Subject != "Urgent: Verify" {
		t.Fatalf("subject: %q", e.Subject)
	}
	if e.Auth.SPF != "fail" || e.Auth.DKIM != "none" || e.Auth.DMARC != "fail" {
		t.Fatalf("auth: %+v", e.Auth)
	}
	if e.Received != 2 {
		t.Fatalf("hops: %d", e.Received)
	}
	if len(e.Links) != 1 || !e.Links[0].Mismatch || !e.Links[0].IPHost || e.Links[0].TextHost != "paypal.com" {
		t.Fatalf("links: %+v", e.Links)
	}
	if len(e.Attachments) != 1 || !e.Attachments[0].Risky || e.Attachments[0].Size != 5 {
		t.Fatalf("attachments: %+v", e.Attachments)
	}
}

func TestLinkSameSiteNotMismatch(t *testing.T) {
	ls := ExtractLinks(`<a href="https://www.example.com/x">example.com</a>`, 10)
	if len(ls) != 1 || ls[0].Mismatch {
		t.Fatalf("%+v", ls)
	}
}

func TestTooLarge(t *testing.T) {
	big := "From: a@b.example\r\n\r\n" + strings.Repeat("A", 100)
	_, err := Parse(strings.NewReader(big), Limits{MaxBytes: 50})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestNotEmail(t *testing.T) {
	_, err := Parse(bytes.NewReader([]byte{0, 1, 2, 3}), DefaultLimits)
	if !errors.Is(err, ErrNotEmail) {
		t.Fatalf("got %v", err)
	}
}

// A MIME bomb: deeply nested multiparts must terminate with a warning.
func TestNestingBomb(t *testing.T) {
	var b strings.Builder
	b.WriteString("From: a@b.example\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n")
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&b, "--b%d\r\nContent-Type: multipart/mixed; boundary=b%d\r\n\r\n", i, i+1)
	}
	e, err := Parse(strings.NewReader(b.String()), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Warnings) == 0 {
		t.Fatal("expected a nesting warning")
	}
}

// Thousands of tiny parts must be capped.
func TestPartFlood(t *testing.T) {
	var b strings.Builder
	b.WriteString("From: a@b.example\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n")
	for i := 0; i < 5000; i++ {
		b.WriteString("--B\r\nContent-Type: text/plain\r\n\r\nx\r\n")
	}
	b.WriteString("--B--\r\n")
	e, err := Parse(strings.NewReader(b.String()), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Warnings) == 0 {
		t.Fatal("expected a parts warning")
	}
}

// Header injection characters must not survive into the subject.
func TestControlCharsStripped(t *testing.T) {
	e, err := Parse(strings.NewReader("From: a@b.example\r\nSubject: hi\x1b[31mred\x07\r\n\r\nx"), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(e.Subject, "\x1b\x07") {
		t.Fatalf("control chars left: %q", e.Subject)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(phish)
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = Parse(strings.NewReader(s), DefaultLimits)
	})
}
func TestExtractTextAndHTMLBodies(t *testing.T) {
	raw := "From: sender@example.com\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/alternative; boundary=ALT\r\n\r\n" +

		"--ALT\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n\r\n" +
		"Please verify=20your account.\r\n" +

		"--ALT\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n\r\n" +
		"<p>Please <b>verify</b> your account.</p>\r\n" +

		"--ALT--\r\n"

	e, err := Parse(strings.NewReader(raw), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(e.TextBody, "Please verify your account.") {
		t.Fatalf("plain text body not extracted correctly: %q", e.TextBody)
	}

	if !strings.Contains(e.HTMLBody, "<b>verify</b>") {
		t.Fatalf("HTML body not extracted correctly: %q", e.HTMLBody)
	}
}
