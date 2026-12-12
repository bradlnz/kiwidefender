package model

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"
)

// RequestEvidence is explicitly selected by instrumentation, never collected automatically.
// Exporters must remove application-specific secrets and personal data before sending it.
type RequestEvidence struct {
	Headers       map[string][]string `json:"headers"`
	Body          json.RawMessage     `json:"body,omitempty"`
	HeadersStatus string              `json:"headers_status"`
	BodyStatus    string              `json:"body_status"`
}

// SanitizeRequest applies the same retention boundary to OTLP and SDK event batches.
func SanitizeRequest(in *RequestEvidence) *RequestEvidence {
	if in == nil {
		return nil
	}
	out := &RequestEvidence{HeadersStatus: requestMissing(in.HeadersStatus), BodyStatus: requestMissing(in.BodyStatus)}
	if in.Headers != nil {
		out.Headers, out.HeadersStatus = map[string][]string{}, "captured"
		if in.HeadersStatus == "partial" {
			out.HeadersStatus = "partial"
		}
		keys := make([]string, 0, len(in.Headers))
		for key := range in.Headers {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for i, key := range keys {
			name := strings.ToLower(key)
			if i >= 32 || len(name) == 0 || len(name) > 128 || strings.IndexFunc(name, func(r rune) bool {
				return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~", r)
			}) >= 0 {
				out.HeadersStatus = "partial"
				continue
			}
			switch name {
			case "accept", "accept-encoding", "accept-language", "content-type", "content-length", "user-agent", "host":
				for _, value := range in.Headers[key] {
					if len(out.Headers[name]) >= 4 || len(value) > 1024 || !utf8.ValidString(value) || strings.ContainsAny(value, "\r\n\x00") {
						out.HeadersStatus = "partial"
						continue
					}
					out.Headers[name] = append(out.Headers[name], value)
				}
			default:
				out.Headers[name] = []string{"[REDACTED]"}
			}
		}
		if b, _ := json.Marshal(out.Headers); len(b) > 8192 {
			out.Headers, out.HeadersStatus = nil, "size_limit"
		}
	}
	if len(in.Body) != 0 {
		out.BodyStatus = "invalid_json"
		if len(in.Body) > 8192 {
			out.BodyStatus = "size_limit"
		} else if utf8.Valid(in.Body) && json.Valid(in.Body) {
			var value any
			decoder := json.NewDecoder(bytes.NewReader(in.Body))
			decoder.UseNumber()
			if decoder.Decode(&value) == nil && redactRequestBody(value, 0) {
				out.Body, _ = json.Marshal(value)
				out.BodyStatus = "captured"
				if len(out.Body) > 8192 {
					out.Body, out.BodyStatus = nil, "size_limit"
				}
			} else {
				out.BodyStatus = "depth_limit"
			}
		}
	}
	return out
}

func requestMissing(status string) string {
	switch status {
	case "size_limit", "invalid_json", "depth_limit", "partial":
		return status
	default:
		return "not_captured"
	}
}

func redactRequestBody(value any, depth int) bool {
	if depth > 16 {
		return false
	}
	switch x := value.(type) {
	case map[string]any:
		for key, child := range x {
			name := strings.Map(func(r rune) rune {
				if r == '-' || r == '_' || r == '.' || r == ' ' {
					return -1
				}
				return r
			}, strings.ToLower(key))
			sensitive := false
			for _, part := range []string{"password", "passwd", "secret", "token", "apikey", "authorization", "cookie", "credential", "session", "privatekey", "creditcard", "cardnumber", "email", "phone", "address", "ssn"} {
				sensitive = sensitive || strings.Contains(name, part)
			}
			if sensitive {
				x[key] = "[REDACTED]"
			} else if !redactRequestBody(child, depth+1) {
				return false
			}
		}
	case []any:
		for _, child := range x {
			if !redactRequestBody(child, depth+1) {
				return false
			}
		}
	}
	return true
}
