package scanner

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestKubernetesNamespaceIdentityAndRedaction(t *testing.T) {
	input := `{"SchemaVersion":1,"Resources":[
 {"Namespace":"team-a","Kind":"Deployment","Name":"api","Results":[{"Target":"example/image:1","Type":"alpine","Packages":[{"Name":"example","Version":"1","Arch":"x86_64"}],"Vulnerabilities":[{"VulnerabilityID":"TEST-CVE","PkgName":"example","InstalledVersion":"1","FixedVersion":"2","Severity":"HIGH","Title":"test advisory"}],"Secrets":[{"Match":"must-not-export"}]}]},
 {"Namespace":"team-b","Kind":"Deployment","Name":"api","Error":"private registry credential must-not-export","Results":[{"Target":"Deployment/api","Type":"kubernetes","Misconfigurations":[{"ID":"TEST-CONFIG","Status":"FAIL","Severity":"MEDIUM","Title":"test configuration"}]}]}]}`
	reports, err := Kubernetes(strings.NewReader(input), "lab", time.Now(), "test")
	if err != nil || len(reports) != 2 {
		t.Fatal(err, reports)
	}
	if reports[0].Artifact == reports[1].Artifact || reports[0].Tags["namespace"] != "team-a" || reports[1].Coverage != "unavailable" {
		t.Fatal("namespace or coverage lost", reports)
	}
	b, _ := json.Marshal(reports)
	if strings.Contains(string(b), "must-not-export") {
		t.Fatal("raw evidence leaked")
	}
	if _, err := Kubernetes(strings.NewReader(`{"Findings":[]}`), "lab", time.Now(), "test"); err == nil {
		t.Fatal("summary accepted as full inventory")
	}
}
