package detection

import (
	"github.com/bradlnz/kiwidefender/pkg/inspection"
	"testing"
)

func TestIngressRiskCategoriesAndActions(t *testing.T) {
	for _, tc := range []struct{ signal, reason, outcome, risk, severity string }{
		{"sql_syntax", "suspicious_input", "blocked", "injection", "HIGH"},
		{"xss_syntax", "suspicious_input", "would_block", "cross_site_scripting", "HIGH"},
		{"path_traversal", "suspicious_input", "blocked", "path_traversal", "HIGH"},
		{"", "body_too_large", "rejected", "resource_limit", "MEDIUM"},
		{"", "ambiguous_parameters", "rejected", "malformed_input", "MEDIUM"},
		{"", "unsupported_encoding", "rejected", "unsupported_content", "LOW"},
		{"", "scanner_unavailable", "rejected", "inspection_gap", "MEDIUM"},
	} {
		x, ok := Ingress(inspection.Report{Signal: tc.signal, Reason: tc.reason, Outcome: tc.outcome, Status: 403})
		if !ok || !Valid(x) || x.RiskCategory != tc.risk || x.Severity != tc.severity || x.Outcome != tc.outcome || x.OWASP == "" {
			t.Fatalf("invalid risk mapping: %+v", x)
		}
		if tc.outcome == "would_block" && x.Category == "http.request_blocked" {
			t.Fatal("observation labeled as blocking")
		}
		x.OWASP = "invented"
		if Valid(x) {
			t.Fatal("invalid risk reference accepted")
		}
	}
	if _, ok := Ingress(inspection.Report{Allowed: true, Outcome: "no_match"}); ok {
		t.Fatal("ordinary traffic became an alert")
	}
}
