package portal

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// DetectLocalAI checks local login metadata, never copies OAuth tokens or makes a
// model request. Call before serving. Detection order is the default UI priority.
func (s *Server) DetectLocalAI(ctx context.Context) {
	s.ai.local = map[string]string{}
	dir, err := os.MkdirTemp("", "kiwidefender-ai-detect-")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	for _, id := range []string{"codex", "claude", "gemini"} {
		path, err := exec.LookPath(id)
		if err != nil {
			continue
		}
		authenticated := false
		if id == "gemini" {
			// Gemini has no offline auth-status command. Inspect only the selected
			// login method and existence of its cache, never the cache contents.
			home, _ := os.UserHomeDir()
			if value := os.Getenv("GEMINI_CLI_HOME"); value != "" {
				home = value
			}
			var settings struct {
				Security struct {
					Auth struct {
						SelectedType string `json:"selectedType"`
					} `json:"auth"`
				} `json:"security"`
			}
			b, err := readSmallFile(filepath.Join(home, ".gemini/settings.json"))
			if err == nil && json.Unmarshal(b, &settings) == nil && settings.Security.Auth.SelectedType == "oauth-personal" {
				info, err := os.Stat(filepath.Join(home, ".gemini/oauth_creds.json"))
				authenticated = err == nil && info.Mode().IsRegular() && info.Size() > 0
			}
		} else {
			args := []string{"login", "status"}
			if id == "claude" {
				args = []string{"--safe-mode", "auth", "status"}
			}
			probe, cancel := context.WithTimeout(ctx, 5*time.Second)
			cmd := localCommand(probe, path, dir, args, "")
			b, err := localOutput(cmd, true)
			cancel()
			if err == nil && id == "codex" {
				authenticated = strings.Contains(string(b), "Logged in using ChatGPT")
			} else if err == nil {
				var status struct {
					LoggedIn   bool   `json:"loggedIn"`
					AuthMethod string `json:"authMethod"`
				}
				authenticated = json.Unmarshal(b, &status) == nil && status.LoggedIn && status.AuthMethod == "claude.ai"
			}
		}
		if authenticated {
			s.ai.local[id] = path
		}
	}
}

func (s *Server) providers() []Provider {
	providers := []Provider{}
	if s.ai.local != nil {
		for _, id := range []string{"codex", "claude", "gemini"} {
			ok := s.ai.local[id] != ""
			providers = append(providers, Provider{ID: id, Model: "CLI default", Local: true, Configured: ok, Enabled: ok})
		}
	}
	return append(providers, s.store.Providers()...)
}

func localCommand(ctx context.Context, path, dir string, args []string, input string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(input)
	// Use CLI login stores, not API-key, proxy, cloud-provider or shell-hook env.
	for _, name := range []string{"HOME", "PATH", "USER", "LOGNAME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "GEMINI_CLI_HOME"} {
		if value, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	cmd.Env = append(cmd.Env, "NO_COLOR=1", "NO_BROWSER=1", "LC_ALL=C", "DISABLE_AUTOUPDATER=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	return cmd
}

type cliOutput struct{ bytes.Buffer }

func (b *cliOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 256<<10 {
		return 0, errors.New("CLI output limit")
	}
	return b.Buffer.Write(p)
}
func localOutput(cmd *exec.Cmd, status bool) ([]byte, error) {
	var out cliOutput
	cmd.Stdout, cmd.Stderr = &out, io.Discard
	if status {
		cmd.Stderr = &out
	}
	if err := cmd.Run(); err != nil {
		return nil, errors.New("local AI CLI failed or timed out; check its login, version and account quota")
	}
	return out.Bytes(), nil
}
func readSmallFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular settings file")
	}
	b, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if len(b) > 64<<10 {
		return nil, errors.New("file too large")
	}
	return b, err
}

func geminiSettings(restrictions string) ([]byte, error) {
	// Preserve managed settings, adding only the restrictions for this invocation.
	path := os.Getenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH")
	if path == "" {
		path = "/etc/gemini-cli/settings.json"
	}
	settings := map[string]any{}
	b, err := readSmallFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, errors.New("cannot read Gemini system settings")
	}
	if err == nil {
		var auth struct {
			Security struct {
				Auth struct {
					EnforcedType string `json:"enforcedType"`
				} `json:"auth"`
			} `json:"security"`
		}
		if json.Unmarshal(b, &settings) != nil || settings == nil || json.Unmarshal(b, &auth) != nil {
			return nil, errors.New("invalid Gemini system settings")
		}
		if auth.Security.Auth.EnforcedType != "" && auth.Security.Auth.EnforcedType != "oauth-personal" {
			return nil, errors.New("Gemini system settings require a different authentication method")
		}
	}
	var overlay map[string]any
	_ = json.Unmarshal([]byte(restrictions), &overlay)
	var restrict func(map[string]any, map[string]any)
	restrict = func(dst, src map[string]any) {
		for key, value := range src {
			child, object := value.(map[string]any)
			if existing, ok := dst[key].(map[string]any); ok && object {
				restrict(existing, child)
			} else {
				dst[key] = value
			}
		}
	}
	restrict(settings, overlay)
	return json.Marshal(settings)
}

func (a *AI) explainLocal(ctx context.Context, id, prompt string) (Explanation, error) {
	result := Explanation{Provider: id, Model: "CLI default", AdvisoryOnly: true}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "kiwidefender-ai-")
	if err != nil {
		return result, errors.New("cannot create private AI workspace")
	}
	defer os.RemoveAll(dir)
	var args []string
	switch id {
	case "codex":
		args = []string{"exec", "--ignore-user-config", "--ignore-rules", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only", "--json", "--color", "never", "-c", `approval_policy="never"`, "-c", `web_search="disabled"`, "-c", "project_doc_max_bytes=0"}
		for _, feature := range []string{"shell_tool", "unified_exec", "shell_snapshot", "apps", "plugins", "hooks", "multi_agent", "view_image", "browser_use", "browser_use_external", "computer_use", "image_generation", "code_mode", "code_mode_host", "memories", "workspace_dependencies", "skill_search"} {
			args = append(args, "--disable", feature)
		}
		args = append(args, "--enable", "skip_host_skill_discovery", "-")
	case "claude":
		args = []string{"--safe-mode", "--print", "--output-format", "json", "--tools", "", "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence", "--max-turns", "1", "--system-prompt", explanationInstructions}
	case "gemini":
		// Per-invocation settings turn off tools, hooks, extensions and context
		// discovery while leaving the CLI's existing OAuth store in its home.
		settings := `{"security":{"auth":{"selectedType":"oauth-personal","enforcedType":"oauth-personal"}},"tools":{"core":[],"discoveryCommand":"","callCommand":""},"admin":{"mcp":{"enabled":false},"extensions":{"enabled":false},"skills":{"enabled":false}},"hooksConfig":{"enabled":false},"context":{"fileName":[],"includeDirectories":[],"includeDirectoryTree":false,"loadFromIncludeDirectories":false},"telemetry":{"enabled":false},"general":{"enableAutoUpdate":false},"model":{"maxSessionTurns":1}}`
		config, err := geminiSettings(settings)
		if err != nil {
			return result, err
		}
		if err = os.WriteFile(filepath.Join(dir, "settings.json"), config, 0600); err != nil {
			return result, err
		}
		if err = os.WriteFile(filepath.Join(dir, "deny.toml"), []byte("[[rule]]\ntoolName = \"*\"\ndecision = \"deny\"\npriority = 999\n"), 0600); err != nil {
			return result, err
		}
		args = []string{"--prompt", "Explain only the supplied evidence from stdin. Do not use tools.", "--output-format", "json", "--extensions", "none", "--allowed-mcp-server-names", "kiwidefender-no-mcp", "--policy", filepath.Join(dir, "deny.toml")}
	default:
		return result, errors.New("unsupported local provider")
	}
	cmd := localCommand(ctx, a.local[id], dir, args, prompt)
	if id == "gemini" {
		cmd.Env = append(cmd.Env, "GEMINI_CLI_SYSTEM_SETTINGS_PATH="+filepath.Join(dir, "settings.json"))
	}
	b, err := localOutput(cmd, false)
	if err != nil {
		return result, err
	}
	if id == "codex" {
		lines := bufio.NewScanner(bytes.NewReader(b))
		lines.Buffer(make([]byte, 4096), 256<<10)
		for lines.Scan() {
			var event struct {
				Type string                      `json:"type"`
				Item struct{ Type, Text string } `json:"item"`
			}
			if json.Unmarshal(lines.Bytes(), &event) != nil {
				return result, errors.New("invalid local AI response")
			}
			if event.Type == "item.completed" && event.Item.Type == "agent_message" {
				result.Text = event.Item.Text
			}
		}
		if lines.Err() != nil {
			return result, errors.New("invalid local AI response")
		}
	} else {
		var response struct {
			Result   string          `json:"result"`
			Response string          `json:"response"`
			IsError  bool            `json:"is_error"`
			Error    json.RawMessage `json:"error"`
		}
		if json.Unmarshal(b, &response) != nil || response.IsError || len(response.Error) > 0 && string(response.Error) != "null" {
			return result, errors.New("local AI could not produce an explanation; check login and quota")
		}
		result.Text = response.Result
		if id == "gemini" {
			result.Text = response.Response
		}
	}
	result.Text = strings.TrimSpace(result.Text)
	if result.Text == "" {
		return result, errors.New("local AI returned no explanation")
	}
	if len(result.Text) > 16384 {
		result.Text, result.Truncated = result.Text[:16384], true
	}
	return result, nil
}
