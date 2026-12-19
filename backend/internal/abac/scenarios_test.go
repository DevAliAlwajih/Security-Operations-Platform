package abac

import (
	"os"
	"slices"
	"testing"
)

func defaultEngine(t testing.TB) *Engine {
	t.Helper()
	b, err := os.ReadFile("../../policies/default.json")
	if err != nil {
		t.Fatal(err)
	}
	e := New(nil)
	if err := e.LoadJSON(b); err != nil {
		t.Fatalf("default policies must load: %v", err)
	}
	return e
}

func user(id, role, dept, clearance string, consent bool) Attrs {
	return Attrs{"id": id, "role": role, "department": dept, "clearance": clearance, "ai_consent": consent}
}

func dataset(dept, sens, egress string) Attrs {
	return Attrs{"type": "log_dataset", "id": "ds1", "owner_id": "u9", "department": dept, "sensitivity": sens, "ai_egress": egress}
}

func email(sens, egress string) Attrs {
	return Attrs{"type": "email", "id": "m1", "owner_id": "u9", "department": "soc", "sensitivity": sens, "ai_egress": egress}
}

func batch(owner string, files int) Attrs {
	return Attrs{"type": "email_batch", "id": "b1", "owner_id": owner, "department": "soc", "sensitivity": "internal", "ai_egress": "allowed", "file_count": files}
}

func env(session, zone string) Attrs {
	e := Attrs{}
	if session != "" {
		e["session_status"] = session
	}
	if zone != "" {
		e["network_zone"] = zone
	}
	return e
}

var corp = env("active", "corp")

// Each case is one row of the scenario table in docs/abac-model.md.
func TestScenarios(t *testing.T) {
	analyst := user("a1", "analyst", "soc", "confidential", true)
	cases := []struct {
		name       string
		req        Request
		want       bool
		wantPolicy string // a policy id that must appear in Permits (when allowed) or Forbids (when denied)
	}{
		{"S01 analyst asks own-department dataset", Request{analyst, dataset("soc", "internal", "masked"), corp, "log.ask"}, true, "permit-log-query-own-dept"},
		{"S02 analyst of another department", Request{user("a2", "analyst", "hr", "confidential", true), dataset("soc", "internal", "masked"), corp, "log.ask"}, false, ""},
		{"S03 clearance too low", Request{user("a3", "analyst", "soc", "internal", true), dataset("soc", "confidential", "masked"), corp, "log.ask"}, false, ""},
		{"S04 auditor cannot view raw lines", Request{user("u5", "auditor", "soc", "confidential", false), dataset("soc", "internal", "masked"), corp, "log.view_raw"}, false, ""},
		{"S05 auditor views results", Request{user("u5", "auditor", "soc", "confidential", false), dataset("soc", "internal", "masked"), corp, "log.view_results"}, true, "permit-log-results-auditor"},
		{"S06 analyst views raw lines of own dataset", Request{analyst, dataset("soc", "internal", "masked"), corp, "log.view_raw"}, true, "permit-log-query-own-dept"},
		{"S07 viewer cannot upload", Request{user("v1", "viewer", "soc", "confidential", false), dataset("soc", "internal", "masked"), corp, "log.upload"}, false, ""},
		{"S08 admin reads any department", Request{user("ad", "admin", "it", "restricted", true), dataset("hr", "confidential", "masked"), corp, "log.view_raw"}, true, "permit-log-admin"},
		{"S09a expired session", Request{analyst, dataset("soc", "internal", "masked"), env("expired", "corp"), "log.ask"}, false, "deny-inactive-session"},
		{"S09b revoked session", Request{analyst, dataset("soc", "internal", "masked"), env("revoked", "corp"), "log.ask"}, false, "deny-inactive-session"},
		{"S10 missing session status fails closed", Request{analyst, dataset("soc", "internal", "masked"), env("", "corp"), "log.ask"}, false, "deny-inactive-session"},
		{"S11a restricted data from external network", Request{user("ad", "admin", "it", "restricted", true), dataset("soc", "restricted", "masked"), env("active", "external"), "log.view_raw"}, false, "deny-restricted-off-network"},
		{"S11b restricted data over VPN", Request{user("ad", "admin", "it", "restricted", true), dataset("soc", "restricted", "masked"), env("active", "vpn"), "log.view_raw"}, true, "permit-log-admin"},
		{"S11c restricted data, zone unknown", Request{user("ad", "admin", "it", "restricted", true), dataset("soc", "restricted", "masked"), env("active", ""), "log.view_raw"}, false, "deny-restricted-off-network"},
		{"S12 masked question about logs may go to AI", Request{analyst, dataset("soc", "internal", "masked"), corp, "ai.send"}, true, "permit-ai-send-masked"},
		{"S13 log data can never be sent as allowed", Request{user("ad", "admin", "it", "restricted", true), dataset("soc", "internal", "allowed"), corp, "ai.send"}, false, "deny-raw-logs-to-ai"},
		{"S14a email to AI with consent", Request{analyst, email("internal", "allowed"), corp, "ai.send"}, true, "permit-ai-send-allowed-consent"},
		{"S14b email to AI without consent", Request{user("a4", "analyst", "soc", "confidential", false), email("internal", "allowed"), corp, "ai.send"}, false, ""},
		{"S14c consent attribute missing", Request{Attrs{"id": "a5", "role": "analyst", "department": "soc", "clearance": "confidential"}, email("internal", "allowed"), corp, "ai.send"}, false, ""},
		{"S15 viewer cannot send to AI even with consent", Request{user("v2", "viewer", "soc", "confidential", true), email("internal", "allowed"), corp, "ai.send"}, false, ""},
		{"S16 egress none beats everything", Request{user("ad", "admin", "it", "restricted", true), email("internal", "none"), corp, "ai.send"}, false, "deny-ai-egress-none"},
		{"S17 viewer analyses an email", Request{user("v3", "viewer", "soc", "internal", false), email("internal", "allowed"), corp, "email.analyze"}, true, "permit-email-analyze"},
		{"S18a batch of 20 files", Request{analyst, batch("a1", 20), corp, "emailbatch.submit"}, true, "permit-batch-submit"},
		{"S18b batch of 21 files", Request{analyst, batch("a1", 21), corp, "emailbatch.submit"}, false, "deny-batch-over-limit"},
		{"S19a owner streams own batch", Request{analyst, batch("a1", 5), corp, "emailbatch.stream"}, true, "permit-batch-owner"},
		{"S19b another analyst cannot stream it", Request{user("a9", "analyst", "soc", "confidential", true), batch("a1", 5), corp, "emailbatch.stream"}, false, ""},
		{"S20 admin views another user's batch results", Request{user("ad", "admin", "it", "restricted", true), batch("a1", 5), corp, "emailbatch.view_results"}, true, "permit-batch-admin-view"},
		{"S25 owner below batch sensitivity cannot stream", Request{user("a1", "analyst", "soc", "public", true), batch("a1", 5), corp, "emailbatch.stream"}, false, ""},
		{"S26 admin below batch sensitivity cannot view", Request{user("ad", "admin", "it", "public", true), batch("a1", 5), corp, "emailbatch.view_results"}, false, ""},
		{"S27 masked egress does not apply to email resources", Request{analyst, email("internal", "masked"), corp, "ai.send"}, false, ""},
		{"S28 masked send below dataset sensitivity", Request{user("a6", "analyst", "soc", "internal", true), dataset("soc", "confidential", "masked"), corp, "ai.send"}, false, ""},
		{"S29 consented send below email sensitivity", Request{user("a7", "analyst", "soc", "public", true), email("internal", "allowed"), corp, "ai.send"}, false, ""},
		{"S30 masked send at exactly the dataset sensitivity", Request{user("a8", "analyst", "soc", "confidential", false), dataset("soc", "confidential", "masked"), corp, "ai.send"}, true, "permit-ai-send-masked"},
		{"S21a admin manages policies from corp", Request{user("ad", "admin", "it", "restricted", true), Attrs{"type": "policy", "id": "p"}, corp, "admin.manage_policies"}, true, "permit-admin-manage"},
		{"S21b admin manages policies from outside", Request{user("ad", "admin", "it", "restricted", true), Attrs{"type": "policy", "id": "p"}, env("active", "external"), "admin.manage_policies"}, false, ""},
		{"S22 analyst manages users", Request{analyst, Attrs{"type": "user", "id": "x"}, corp, "admin.manage_users"}, false, ""},
		{"S23a auditor reads the audit log", Request{user("u5", "auditor", "soc", "confidential", false), Attrs{"type": "audit_log", "id": "all"}, corp, "audit.read"}, true, "permit-audit-read"},
		{"S23b analyst reads the audit log", Request{analyst, Attrs{"type": "audit_log", "id": "all"}, corp, "audit.read"}, false, ""},
		{"S24 unknown action", Request{user("ad", "admin", "it", "restricted", true), dataset("soc", "internal", "masked"), corp, "log.delete"}, false, ""},
	}
	e := defaultEngine(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := e.Decide(tc.req)
			if d.Allowed != tc.want {
				t.Fatalf("allowed=%v want %v; %+v", d.Allowed, tc.want, d)
			}
			if tc.wantPolicy != "" {
				ids := d.Permits
				if !tc.want {
					ids = d.Forbids
				}
				if !slices.Contains(ids, tc.wantPolicy) {
					t.Fatalf("want policy %q in %v (%+v)", tc.wantPolicy, ids, d)
				}
			}
		})
	}
}

// Every permit in the default set must be reachable and every action must be denied by default for a stranger:
// a guard against a policy file that silently permits too much or nothing.
func TestDefaultSetShape(t *testing.T) {
	e := defaultEngine(t)
	if e.PolicyCount() != 17 {
		t.Fatalf("policy count = %d, docs/abac-model.md lists 17", e.PolicyCount())
	}
	stranger := user("nobody", "stranger", "none", "public", false)
	for _, a := range []string{"log.upload", "log.ask", "log.execute", "log.view_results", "log.view_raw", "email.analyze",
		"emailbatch.submit", "emailbatch.stream", "emailbatch.view_results", "ai.send", "admin.manage_users", "admin.manage_policies", "audit.read"} {
		for _, res := range []Attrs{dataset("soc", "public", "masked"), email("public", "masked"), batch("someone", 1), {"type": "user", "id": "x"}, {"type": "policy", "id": "x"}, {"type": "audit_log", "id": "x"}} {
			if d := e.Decide(Request{stranger, res, corp, a}); d.Allowed {
				t.Fatalf("stranger allowed %s on %v: %+v", a, res["type"], d)
			}
		}
	}
}
