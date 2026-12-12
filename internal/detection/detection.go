// Package detection classifies log evidence; matches are indicators, not proof
// of exploitation. Raw log messages, request queries and headers are not exported.
package detection

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

type Indicator struct {
	Request       *model.RequestEvidence `json:"request,omitempty"`
	RiskCategory  string                 `json:"risk_category,omitempty"`
	OWASP         string                 `json:"owasp,omitempty"`
	Outcome       string                 `json:"outcome,omitempty"`
	Source        string                 `json:"source"`
	Category      string                 `json:"category"`
	Severity      string                 `json:"severity"`
	SourceIP      string                 `json:"source_ip,omitempty"`
	Account       string                 `json:"account,omitempty"`
	Method        string                 `json:"method,omitempty"`
	Status        int                    `json:"status,omitempty"`
	Rule          string                 `json:"rule"`
	Count         int                    `json:"count,omitempty"`
	WindowSeconds int                    `json:"window_seconds,omitempty"`
}

var login = regexp.MustCompile(`^(Failed password|Failed publickey|Accepted password|Accepted publickey) for (?:invalid user )?([^ ]+) from ([^ ]+) port `)
var invalidUser = regexp.MustCompile(`^Invalid user ([^ ]+) from ([^ ]+) port `)

func Journal(raw []byte) (Indicator, bool) {
	var row struct {
		Identifier string `json:"SYSLOG_IDENTIFIER"`
		Message    string `json:"MESSAGE"`
		Executable string `json:"_EXE"`
	}
	if json.Unmarshal(raw, &row) != nil {
		return Indicator{}, false
	}
	out := Indicator{Source: "os.auth", Severity: "INFO"}
	if row.Identifier == "sshd" || row.Identifier == "sshd-session" {
		if row.Executable != "/usr/sbin/sshd" && row.Executable != "/usr/lib/openssh/sshd-session" && row.Executable != "/usr/lib/ssh/sshd-session" {
			return out, false
		}
		match := login.FindStringSubmatch(row.Message)
		if len(match) > 0 {
			out.Account, out.SourceIP = match[2], match[3]
			if strings.HasPrefix(match[1], "Failed") {
				out.Category = "login.failed"
				out.Severity = "LOW"
			} else {
				out.Category = "login.accepted"
			}
			out.Rule = "ssh.authentication"
		} else if match := invalidUser.FindStringSubmatch(row.Message); len(match) > 0 {
			out.Account, out.SourceIP = match[1], match[2]
			out.Category = "login.invalid_user"
			out.Severity = "LOW"
			out.Rule = "ssh.invalid_user"
		} else {
			return out, false
		}
		if net.ParseIP(out.SourceIP) == nil || len(out.Account) > 128 {
			return Indicator{}, false
		}
		return out, true
	}
	if row.Identifier == "sudo" {
		if row.Executable != "/usr/bin/sudo" {
			return out, false
		}
		switch {
		case strings.Contains(row.Message, "authentication failure"), strings.Contains(row.Message, "incorrect password"), strings.Contains(row.Message, "NOT in sudoers"), strings.Contains(row.Message, "not allowed"):
			out.Category = "privilege.denied"
			out.Severity = "MEDIUM"
			out.Rule = "sudo.denied"
		case strings.Contains(row.Message, "COMMAND="):
			out.Category = "privilege.command"
			out.Rule = "sudo.command"
		default:
			return out, false
		}
		return out, true
	}
	return out, false
}

func Traefik(raw []byte) (Indicator, bool) {
	var row struct {
		ClientHost, ClientAddr, RequestMethod, RequestPath string
		DownstreamStatus                                   int
	}
	if json.Unmarshal(raw, &row) != nil || row.DownstreamStatus < 100 || row.DownstreamStatus > 599 {
		return Indicator{}, false
	}
	ip := row.ClientHost
	if ip == "" {
		ip, _, _ = net.SplitHostPort(row.ClientAddr)
	}
	if net.ParseIP(ip) == nil {
		return Indicator{}, false
	}
	out := Indicator{Source: "kubernetes.ingress", SourceIP: ip, Method: row.RequestMethod, Status: row.DownstreamStatus, Severity: "LOW"}
	if len(out.Method) > 16 {
		return Indicator{}, false
	}
	// Inspect only the path. Query values, tokens and arbitrary payloads stay local.
	path := strings.SplitN(row.RequestPath, "?", 2)[0]
	for i := 0; i < 2; i++ {
		decoded, err := url.PathUnescape(path)
		if err != nil {
			break
		}
		path = decoded
	}
	path = strings.ToLower(path)
	switch {
	case strings.Contains(path, "../"), strings.Contains(path, `..\`):
		out.Category = "http.probe"
		out.Rule = "path_traversal"
		out.Severity = "HIGH"
	case strings.Contains(path, "/.env"), strings.Contains(path, "/.git/"), strings.Contains(path, "/etc/passwd"), strings.Contains(path, "/wp-login.php"), strings.Contains(path, "/wp-admin"), strings.Contains(path, "/phpmyadmin"):
		out.Category = "http.probe"
		out.Rule = "sensitive_path_probe"
		out.Severity = "MEDIUM"
	case row.DownstreamStatus == 401 || row.DownstreamStatus == 403:
		out.Category = "http.auth_failed"
		out.Rule = "http.access_denied"
	case row.DownstreamStatus >= 500:
		out.Category = "http.server_error"
		out.Rule = "http.server_error"
		out.Severity = "INFO"
	default:
		return out, false
	}
	return out, true
}

type Detector struct {
	Failures  map[string][]time.Time
	Threshold int
	Window    time.Duration
}

func (d *Detector) Observe(at time.Time, in Indicator) []Indicator {
	threshold, window := d.Threshold, d.Window
	if threshold == 0 {
		threshold = 5
	}
	if window == 0 {
		window = 5 * time.Minute
	}
	if d.Failures == nil {
		d.Failures = map[string][]time.Time{}
	}
	cutoff := at.Add(-window)
	for key, values := range d.Failures {
		n := 0
		for _, v := range values {
			if !v.Before(cutoff) {
				values[n] = v
				n++
			}
		}
		if n == 0 {
			delete(d.Failures, key)
		} else {
			d.Failures[key] = values[:n]
		}
	}
	out := []Indicator{in}
	key := in.Source + ":" + in.SourceIP
	if in.SourceIP == "" {
		return out
	}
	switch in.Category {
	case "http.inspection_rejected", "http.request_blocked", "login.failed", "http.auth_failed":
		if len(d.Failures) >= 4096 && len(d.Failures[key]) == 0 {
			return out
		}
		previous := len(d.Failures[key])
		values := append(d.Failures[key], at)
		if len(values) > threshold {
			values = values[len(values)-threshold:]
		}
		d.Failures[key] = values
		if len(values) == threshold && previous < threshold {
			alert := in
			alert.Category = "authentication.burst"
			alert.Severity = "HIGH"
			alert.Rule = "repeated_authentication_failures"
			alert.Count = len(values)
			alert.WindowSeconds = int(window.Seconds())
			out = append(out, alert)
		}
	case "login.accepted":
		if len(d.Failures[key]) >= threshold {
			alert := in
			alert.Category = "login.success_after_failures"
			alert.Severity = "HIGH"
			alert.Rule = "success_after_authentication_burst"
			alert.Count = len(d.Failures[key])
			alert.WindowSeconds = int(window.Seconds())
			out = append(out, alert)
		}
	}
	return out
}

func Valid(x Indicator) bool {
	if !validRisk(x) {
		return false
	}
	if x.Source != "os.auth" && x.Source != "kubernetes.ingress" && x.Source != "application.http" {
		return false
	}
	switch x.Category {
	case "http.inspection_rejected", "http.request_blocked", "login.failed", "login.accepted", "login.invalid_user", "privilege.denied", "privilege.command", "http.probe", "http.auth_failed", "http.server_error", "authentication.burst", "login.success_after_failures":
	default:
		return false
	}
	switch x.Severity {
	case "INFO", "LOW", "MEDIUM", "HIGH":
	default:
		return false
	}
	return (x.SourceIP == "" || net.ParseIP(x.SourceIP) != nil) && len(x.Account) <= 128 && len(x.Method) <= 16 && len(x.Rule) > 0 && len(x.Rule) <= 128 && x.Count >= 0 && x.Count <= 1000 && x.WindowSeconds >= 0 && x.WindowSeconds <= 3600 && x.Status >= 0 && x.Status <= 599
}
