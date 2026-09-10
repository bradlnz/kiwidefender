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

func TestKubernetesUnversionedGoModule(t *testing.T) {
	input := `{"Resources":[{"Kind":"Pod","Name":"metrics-server","Results":[{"Type":"gobinary","Packages":[{"Name":"sigs.k8s.io/metrics-server"},{"Name":"example.com/dependency","Version":"v1.0.0"}]}]}]}`
	reports, err := Kubernetes(strings.NewReader(input), "lab", time.Now(), "test")
	if err != nil || len(reports) != 1 {
		t.Fatal(err, reports)
	}
	r := reports[0]
	if r.Packages != 2 || r.Inventory[0].Version != "unknown" || r.Inventory[1].Version != "v1.0.0" || r.Coverage != "partial" || len(r.Warnings) != 2 {
		t.Fatal("unversioned inventory or coverage lost", r)
	}
	if _, err := Kubernetes(strings.NewReader(strings.Replace(input, "sigs.k8s.io/metrics-server", "", 1)), "lab", time.Now(), "test"); err == nil {
		t.Fatal("unnamed package accepted")
	}
}
