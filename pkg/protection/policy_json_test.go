package protection

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestSharedPolicyJSON(t *testing.T) {
	data, err := os.ReadFile("../../testdata/protection/policy-json.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			Name  string `json:"name"`
			JSON  string `json:"json"`
			Valid bool   `json:"valid"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			e := engine(t, policy())
			err := e.Activate([]byte(tc.JSON))
			if (err == nil) != tc.Valid {
				t.Fatalf("valid=%v, error=%v", tc.Valid, err)
			}
			want := int64(1)
			if tc.Valid {
				want = 2
			}
			if e.Decide(input()).Generation != want {
				t.Fatal("invalid update changed active generation")
			}
		})
	}
}

func TestAmbiguousPolicyPreservesRevocationAndBudget(t *testing.T) {
	p := policy()
	p.Rate.Limit = 1
	e := engine(t, p)
	if !e.Decide(input()).Allowed {
		t.Fatal("initial request denied")
	}
	p.Generation++
	data := strings.Replace(string(encoded(p)), `"mode":"enforce"`, `"mode":"enforce","mode":"observe"`, 1)
	if e.Activate([]byte(data)) == nil {
		t.Fatal("duplicate mode accepted")
	}
	if d := e.Decide(input()); d.Status != 429 || d.Generation != 1 {
		t.Fatalf("budget changed: %+v", d)
	}
	in := input()
	in.Principal.Agent = "revoked-agent"
	if d := e.Decide(in); d.Allowed || d.Reason != "identity_blocked" {
		t.Fatalf("revocation changed: %+v", d)
	}
}

func TestPolicyJSONBounds(t *testing.T) {
	for _, b := range [][]byte{
		[]byte("[" + strings.Repeat("[", 16) + "0" + strings.Repeat("]", 16) + "]"),
		[]byte("[" + strings.Repeat("0,", 65536) + "0]"),
		append([]byte(`{"mode":"`), 0xff, '"', '}'),
	} {
		if validPolicyJSON(b) {
			t.Fatal("accepted excessive or invalid policy JSON")
		}
	}
}

func FuzzPolicyJSON(f *testing.F) {
	f.Add(encoded(policy()))
	f.Add([]byte(`{"mode":"enforce","\u006dode":"observe"}`))
	f.Add([]byte(`{"rate":{"limit":1e6}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxPolicyBytes {
			return
		}
		if validPolicyJSON(b) && !json.Valid(b) {
			t.Fatal("invalid JSON accepted")
		}
	})
}
