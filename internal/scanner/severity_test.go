package scanner

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOSVSeverity(t *testing.T) {
	for _, test := range []struct{ kind, vector, rating, score string }{
		{"CVSS_V2", "AV:N/AC:L/Au:N/C:C/I:C/A:C", "HIGH", "10.0"},
		{"CVSS_V3", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CRITICAL", "9.8"},
		{"CVSS_V3", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "HIGH", "8.1"},
		{"CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "NONE", "0.0"},
		{"CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", "CRITICAL", "10.0"},
		{"CVSS_V3", "CVSS:3.1/AV:N", "UNKNOWN", ""},
		{"CVSS_V3", "9.8", "UNKNOWN", ""},
	} {
		v := vulnerability{Severity: []osvSeverity{{test.kind, test.vector}}}
		rating, source := v.severity(Package{})
		if rating != test.rating || !strings.Contains(source, test.score) {
			t.Errorf("%s: %s %s", test.vector, rating, source)
		}
	}
	var v vulnerability
	if err := json.Unmarshal([]byte(`{"database_specific":{"severity":"MODERATE"},"affected":[{"package":{"name":"example","ecosystem":"Go"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]}`), &v); err != nil {
		t.Fatal(err)
	}
	if rating, _ := v.severity(Package{Name: "example", Ecosystem: "Go"}); rating != "CRITICAL" {
		t.Fatal(rating)
	}
	if rating, _ := v.severity(Package{Name: "other", Ecosystem: "Go"}); rating != "MEDIUM" {
		t.Fatal("used another package's score", rating)
	}
	v.Severity = []osvSeverity{{"CVSS_V4", "invalid"}, {"CVSS_V3", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
	if rating, _ := v.severity(Package{}); rating != "HIGH" {
		t.Fatal("invalid newer vector hid valid score", rating)
	}
}
