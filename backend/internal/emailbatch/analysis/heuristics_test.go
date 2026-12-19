package analysis

import (
	"strings"
	"testing"

	"securityplatform/internal/emailbatch/emlparse"
	"securityplatform/internal/emailbatch/model"
)

func parse(t *testing.T, raw string) *emlparse.Email {
	t.Helper()
	e, err := emlparse.Parse(strings.NewReader(raw), emlparse.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestPhishingScoresHigh(t *testing.T) {
	e := parse(t, "From: x@paypa1.example\r\nReply-To: y@evil.example\r\n"+
		"Authentication-Results: m; spf=fail; dkim=fail; dmarc=fail\r\n"+
		"Content-Type: text/html\r\n\r\n<a href=\"http://1.2.3.4/x\">paypal.com</a>")
	if v := Score(e); v.Label != model.LabelPhishing {
		t.Fatalf("%+v", v)
	}
}

func TestLegitScoresSafe(t *testing.T) {
	e := parse(t, "From: news@shop.example\r\nAuthentication-Results: m; spf=pass; dkim=pass; dmarc=pass\r\n"+
		"Content-Type: text/html\r\n\r\n<a href=\"https://shop.example/sale\">shop.example/sale</a>")
	if v := Score(e); v.Label != model.LabelNoSignsFound {
		t.Fatalf("%+v", v)
	}
}

func TestMissingFromIsNotSafe(t *testing.T) {
	e := parse(t, "To: user@example.com\r\n"+
		"Subject: no sender\r\n\r\n"+
		"Hello\r\n")

	v := Score(e)

	if v.Label == model.LabelNoSignsFound {
		t.Fatalf("missing From must not be safe: %+v", v)
	}
}

func TestMailingListRoutingDoesNotDoubleCount(t *testing.T) {
	e := parse(t,
		"From: dana@personal-mail.example\r\n"+
			"Reply-To: golang-nuts@lists.example\r\n"+
			"Return-Path: <golang-nuts+bounces@lists.example>\r\n"+
			"Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass\r\n\r\n"+
			"Hello mailing list\r\n")

	v := Score(e)

	if v.Label != model.LabelNoSignsFound {
		t.Fatalf("legitimate mailing-list routing should remain safe: %+v", v)
	}
}
