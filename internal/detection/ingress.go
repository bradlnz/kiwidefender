package detection

import "github.com/bradlnz/kiwidefender/pkg/inspection"

var riskReferences = map[string]string{
	"injection":            "A05:2025",
	"cross_site_scripting": "A05:2025",
	"path_traversal":       "A01:2025",
	"malformed_input":      "A02:2025",
	"resource_limit":       "API4:2023",
	"unsupported_content":  "A02:2025",
	"inspection_gap":       "A09:2025",
}

func validRisk(x Indicator) bool {
	if x.RiskCategory == "" {
		return x.OWASP == "" && x.Outcome == ""
	}
	if riskReferences[x.RiskCategory] == "" || x.OWASP != riskReferences[x.RiskCategory] || x.Source != "application.http" {
		return false
	}
	return x.Outcome == "blocked" || x.Outcome == "would_block" || x.Outcome == "rejected"
}

// Ingress classifies evidence from the existing bounded inspection layers.
// A signature match is a potential threat; a limit or coverage gap is not proof of attack.
func Ingress(report inspection.Report) (Indicator, bool) {
	if report.Outcome != "blocked" && report.Outcome != "would_block" && report.Outcome != "rejected" {
		return Indicator{}, false
	}
	x := Indicator{Source: "application.http", Category: "http.request_blocked", Severity: "MEDIUM", Rule: report.Reason, Outcome: report.Outcome, Status: report.Status, Count: 1}
	if report.Outcome == "would_block" {
		x.Category = "http.probe"
	}
	if report.Outcome == "rejected" {
		x.Category = "http.inspection_rejected"
	}
	switch report.Signal {
	case "sql_syntax", "nosql_operator", "shell_syntax", "template_syntax", "xml_entity":
		x.RiskCategory = "injection"
	case "xss_syntax":
		x.RiskCategory = "cross_site_scripting"
	case "path_traversal":
		x.RiskCategory = "path_traversal"
	}
	if x.RiskCategory != "" {
		x.Severity, x.Rule = "HIGH", report.Signal
	} else {
		switch report.Reason {
		case "body_too_large", "request_target_too_large", "inspection_busy":
			x.RiskCategory = "resource_limit"
		case "unsupported_encoding", "unsupported_media", "unsupported_media_parameters":
			x.RiskCategory, x.Severity = "unsupported_content", "LOW"
		case "inspection_unavailable", "read_deadline_unavailable", "scanner_required", "scanner_unavailable":
			x.RiskCategory = "inspection_gap"
		default:
			x.RiskCategory = "malformed_input"
		}
	}
	x.OWASP = riskReferences[x.RiskCategory]
	return x, Valid(x)
}
