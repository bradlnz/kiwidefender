package portal

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalAILoginDefaultConsentAndIsolation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GEMINI_CLI_HOME", home)
	t.Setenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", filepath.Join(home, "system.json"))
	t.Setenv("PATH", home+":/usr/bin:/bin")
	t.Setenv("OPENAI_API_KEY", "must-not-use-api-billing")
	t.Setenv("ANTHROPIC_API_KEY", "must-not-use-api-billing")
	for _, id := range []string{"codex", "claude", "gemini"} {
		output := `{"type":"item.completed","item":{"type":"agent_message","text":"Check the vendor advisory."}}`
		if id == "claude" {
			output = `{"is_error":false,"result":"Check the vendor advisory."}`
		}
		if id == "gemini" {
			output = `{"response":"Check the vendor advisory."}`
		}
		script := `#!/bin/sh
set -eu
test -z "${OPENAI_API_KEY:-}${ANTHROPIC_API_KEY:-}"
case " $* " in
  *" login status "*) echo 'Logged in using ChatGPT' >&2; exit 0 ;;
  *" auth status "*) echo '{"loggedIn":true,"authMethod":"claude.ai"}'; exit 0 ;;
esac
printf '%s\n' "$@" > "$HOME/args-` + id + `"
cat > "$HOME/prompt-` + id + `"
test "$PWD" != "$HOME"
printf '%s\n' '` + output + `'
`
		if err := os.WriteFile(filepath.Join(home, id), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	os.Mkdir(filepath.Join(home, ".gemini"), 0700)
	os.WriteFile(filepath.Join(home, ".gemini/settings.json"), []byte(`{"security":{"auth":{"selectedType":"oauth-personal"}}}`), 0600)
	os.WriteFile(filepath.Join(home, ".gemini/oauth_creds.json"), []byte("synthetic-cache-not-read"), 0600)
	s := testServer(t)
	s.DetectLocalAI(context.Background())
	providers := s.providers()
	if len(providers) != 5 || providers[0].ID != "codex" || !providers[0].Configured || !providers[1].Configured || !providers[2].Configured {
		t.Fatal(providers)
	}
	cookie, csrf := login(t, s)
	scan, _ := ParseReport(report("private-artifact"), "edge-test")
	s.store.ApplyScan(scan)
	for _, id := range []string{"codex", "claude", "gemini"} {
		input := map[string]any{"provider": id, "finding_id": scan.Findings[0].ID, "consent": false}
		if w := requestServer(s, "POST", "/api/findings/explain", input, cookie, csrf); w.Code != 400 {
			t.Fatal(w.Code)
		}
		if _, err := os.Stat(filepath.Join(home, "prompt-"+id)); !os.IsNotExist(err) {
			t.Fatal("CLI ran without consent")
		}
		input["consent"] = true
		w := requestServer(s, "POST", "/api/findings/explain", input, cookie, csrf)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Check the vendor advisory.") {
			t.Fatal(w.Code, w.Body.String())
		}
		b, _ := os.ReadFile(filepath.Join(home, "prompt-"+id))
		if strings.Contains(string(b), "private-artifact") || strings.Contains(string(b), "window.pwned") || !strings.Contains(string(b), "installed_version") {
			t.Fatal("unsafe evidence payload")
		}
		args, _ := os.ReadFile(filepath.Join(home, "args-"+id))
		required := "--ignore-user-config\n"
		if id == "claude" {
			required = "--tools\n\n"
		}
		if id == "gemini" {
			required = "--policy\n"
		}
		if !strings.Contains(string(args), required) {
			t.Fatal("missing tool restrictions", id)
		}
	}
	b, _ := json.Marshal(s.providers())
	if strings.Contains(string(b), home) || strings.Contains(string(b), "synthetic-cache") {
		t.Fatal("local credentials or paths leaked")
	}
	// Per-invocation restrictions must preserve unrelated managed policy settings.
	os.WriteFile(filepath.Join(home, "system.json"), []byte(`{"security":{"disableYoloMode":true},"policyPaths":["/managed/policies"]}`), 0600)
	config, err := geminiSettings(`{"hooksConfig":{"enabled":false}}`)
	if err != nil || !strings.Contains(string(config), "disableYoloMode") || !strings.Contains(string(config), "/managed/policies") || !strings.Contains(string(config), `"enabled":false`) {
		t.Fatal("managed settings lost", err)
	}
	os.WriteFile(filepath.Join(home, "system.json"), []byte(`{"security":{"auth":{"enforcedType":"vertex-ai"}}}`), 0600)
	if _, err := geminiSettings(`{}`); err == nil {
		t.Fatal("managed authentication bypassed")
	}
	// Installed binaries without account logins do not become enabled providers.
	os.WriteFile(filepath.Join(home, "codex"), []byte("#!/bin/sh\necho 'Logged in using an API key'\n"), 0700)
	os.WriteFile(filepath.Join(home, "claude"), []byte("#!/bin/sh\necho '{\"loggedIn\":false}'\n"), 0700)
	os.Remove(filepath.Join(home, ".gemini/oauth_creds.json"))
	s.DetectLocalAI(context.Background())
	if len(s.ai.local) != 0 {
		t.Fatal("unauthenticated or API-key CLI was enabled")
	}
	// Cancellation kills the process group; provider stderr is never returned.
	os.WriteFile(filepath.Join(home, "codex"), []byte("#!/bin/sh\necho 'secret-error' >&2\nsleep 10\n"), 0700)
	s.ai.local["codex"] = filepath.Join(home, "codex")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = s.ai.explainLocal(ctx, "codex", "synthetic test")
	if err == nil || strings.Contains(err.Error(), "secret-error") || time.Since(start) > 2*time.Second {
		t.Fatal("cancellation or error redaction failed", err)
	}
}
