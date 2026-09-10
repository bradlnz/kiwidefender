package portal

import (
	"github.com/bradlnz/kiwidefender/internal/scanner"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCodeSnippetLazyAndBounded(t *testing.T) {
	s := testStore(t)
	snippet := &scanner.CodeSnippet{StartLine: 2, Text: "<script>untrusted</script>"}
	s.data.Scans = []Scan{{ArtifactType: "repository", Findings: []Finding{{ID: "one", Snippet: snippet}}}}
	for _, d := range buildIndex(s.data, "finding").docs {
		if strings.Contains(string(d.Data), "untrusted") {
			t.Fatal("source in search index")
		}
	}
	fs, _, _ := s.Findings()
	if fs[0].Snippet != nil {
		t.Fatal("source in bulk response")
	}
	server := &Server{store: s}
	w := httptest.NewRecorder()
	server.route(w, httptest.NewRequest("GET", "/api/code/snippet?id=one", nil), [32]byte{}, session{user: User{Role: "viewer"}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "untrusted") {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, bad := range []scanner.CodeSnippet{{StartLine: 0}, {StartLine: 1, Text: strings.Repeat("x", 8193)}, {StartLine: 1, Text: strings.Repeat("\n", 9)}, {StartLine: 1, Text: "\x1b"}} {
		if scanner.ValidateCodeSnippet(&bad) == nil {
			t.Fatal("accepted invalid context")
		}
	}
}
