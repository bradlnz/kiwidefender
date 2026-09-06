// Package inspection implements opt-in, bounded request inspection before a
// handler runs. Signals are suspicion indicators, not proof of exploitation.
package inspection

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Profile is trusted, route-specific configuration, never request input. A
// profile is immutable after New. Only selected signatures are enabled.
type Profile struct {
	Mode             string        // enforce or observe; malformed/unsupported input still rejects.
	MaxBytes         int           // 1..8 MiB, including the complete buffered body.
	MaxConcurrent    int           // 1..16, shared across reads and scans on this Inspector.
	Timeout          time.Duration // 1 ms..10 s, body read + inspection + external scan.
	MediaTypes       []string      // JSON, form, text/plain, or explicitly selected binary types.
	Signals          []string
	DenySHA256       []string // Administrator-supplied exact hashes; no live threat feed.
	ScanBinary       bool     // When set, scan every accepted body, including text types.
	ClamdSocket      string   // Absolute, trusted local Unix socket; never request-controlled.
	BlockExecutables bool
	BlockArchives    bool
}

// Report contains no body fragments, query values, filenames, keys or scanner
// response text. no_match is NOT a safe/clean certification.
type Report struct {
	Allowed bool   `json:"allowed"`
	Status  int    `json:"status"`
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
	Signal  string `json:"signal,omitempty"`
	Scanner string `json:"scanner"`
	SHA256  string `json:"sha256,omitempty"`
}

type Inspector struct {
	p       Profile
	media   map[string]bool
	signals []signature
	hashes  map[string]bool
	slots   chan struct{}
	events  chan Report
	dropped atomic.Uint64
	scanner *Clamd
}

type signature struct {
	id      string
	pattern *regexp.Regexp
}

var signatures = []signature{
	{"sql_syntax", regexp.MustCompile(`(?i)(union\s+(all\s+)?select\b|['"]\s*(or|and)\s+['"0-9]+\s*=|;\s*(drop|alter)\s+table\b)`)},
	{"xss_syntax", regexp.MustCompile(`(?i)(<\s*script\b|javascript\s*:|\bon(error|load|mouseover)\s*=)`)},
	{"shell_syntax", regexp.MustCompile("(?i)(\\$\\(|`[^`\\r\\n]{1,256}`|(;|&&|\\|\\|)\\s*(sh|bash|cmd|powershell|curl|wget)\\b)")},
	{"path_traversal", regexp.MustCompile(`(^|[/\\])\.\.([/\\]|$)`)},
	{"nosql_operator", regexp.MustCompile(`(?i)(\$(where|ne|gt|regex)\b|^(__proto__|constructor|prototype)$)`)},
	{"template_syntax", regexp.MustCompile(`(?i)\{\{[^\r\n]{0,80}(__|config\b|7\s*\*\s*7)`)},
	{"xml_entity", regexp.MustCompile(`(?i)<!\s*(DOCTYPE|ENTITY)\b`)},
	{"prompt_override", regexp.MustCompile(`(?i)(ignore\s+(all\s+)?(previous|prior|system)\s+instructions|reveal\s+(the\s+)?system\s+prompt)`)},
}

func New(p Profile) (*Inspector, error) {
	if (p.Mode != "enforce" && p.Mode != "observe") || p.MaxBytes < 1 || p.MaxBytes > 8<<20 || p.MaxConcurrent < 1 || p.MaxConcurrent > 16 || p.Timeout < time.Millisecond || p.Timeout > 10*time.Second {
		return nil, errors.New("invalid inspection limits or mode")
	}
	i := &Inspector{p: p, media: map[string]bool{}, hashes: map[string]bool{}, slots: make(chan struct{}, p.MaxConcurrent), events: make(chan Report, 1024)}
	if len(p.MediaTypes) == 0 || len(p.MediaTypes) > 32 || len(p.DenySHA256) > 4096 {
		return nil, errors.New("invalid inspection profile")
	}
	for _, m := range p.MediaTypes {
		parsed, params, err := mime.ParseMediaType(m)
		if err != nil || parsed != m || len(params) > 0 || strings.HasPrefix(m, "multipart/") || m == "application/xml" || m == "text/xml" || strings.HasSuffix(m, "+xml") || strings.HasSuffix(m, "+json") {
			return nil, errors.New("unsupported media profile")
		}
		if !isText(m) && !p.ScanBinary {
			return nil, errors.New("binary profiles require a scanner")
		}
		i.media[m] = true
	}
	for _, value := range p.DenySHA256 {
		b, err := hex.DecodeString(value)
		if err != nil || len(b) != 32 {
			return nil, errors.New("invalid blocked digest")
		}
		i.hashes[strings.ToLower(value)] = true
	}
	seen := map[string]bool{}
	for _, name := range p.Signals {
		found := false
		for _, s := range signatures {
			if s.id == name && !seen[name] {
				i.signals = append(i.signals, s)
				seen[name] = true
				found = true
				break
			}
		}
		if !found {
			return nil, errors.New("unknown or duplicate inspection signal")
		}
	}
	if p.ScanBinary {
		scanner, err := NewClamd(p.ClamdSocket, p.Timeout)
		if err != nil {
			return nil, err
		}
		i.scanner = scanner
	}
	return i, nil
}
func isText(m string) bool {
	return m == "application/json" || m == "application/x-www-form-urlencoded" || m == "text/plain"
}
func deny(status int, reason string) Report {
	return Report{Status: status, Outcome: "rejected", Reason: reason, Scanner: "not_run"}
}
func (i *Inspector) observe(r Report) Report {
	if i.p.Mode == "observe" && r.Outcome == "blocked" {
		r.Allowed = true
		r.Status = 200
		r.Outcome = "would_block"
	}
	return r
}
func (i *Inspector) record(r Report) {
	select {
	case i.events <- r:
	default:
		i.dropped.Add(1)
	}
}
func (i *Inspector) Events() <-chan Report { return i.events }
func (i *Inspector) DroppedEvents() uint64 { return i.dropped.Load() }

// Check scans application-owned bytes without writing or executing them. Do not
// mutate data concurrently or release different bytes after a successful check.
// Network request limits must be applied BEFORE allocating data for this API.
func (i *Inspector) Check(ctx context.Context, data []byte, mediaType string) (r Report) {
	defer func() { i.record(r) }()
	select {
	case i.slots <- struct{}{}:
		defer func() { <-i.slots }()
	default:
		return deny(503, "inspection_busy")
	}
	ctx, cancel := context.WithTimeout(ctx, i.p.Timeout)
	defer cancel()
	return i.check(ctx, data, mediaType)
}
func (i *Inspector) check(ctx context.Context, data []byte, mediaType string) Report {
	if ctx.Err() != nil {
		return deny(503, "inspection_unavailable")
	}
	if len(data) > i.p.MaxBytes {
		return deny(413, "body_too_large")
	}
	m, params, err := mime.ParseMediaType(mediaType)
	if err != nil || !i.media[m] {
		return deny(415, "unsupported_media")
	}
	for k, v := range params {
		if k != "charset" || !isText(m) || !strings.EqualFold(v, "utf-8") {
			return deny(415, "unsupported_media_parameters")
		}
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	blocked := func(reason, signal string) Report {
		return i.observe(Report{Status: 403, Outcome: "blocked", Reason: reason, Signal: signal, Scanner: "not_run", SHA256: digest})
	}
	pending := Report{}
	for _, candidate := range []struct {
		matched bool
		reason  string
	}{
		{i.hashes[digest], "blocked_digest"},
		{i.p.BlockExecutables && executable(data), "executable_upload"},
		{i.p.BlockArchives && archive(data), "archive_upload"},
	} {
		if candidate.matched && pending.Outcome == "" {
			pending = blocked(candidate.reason, "")
			if !pending.Allowed {
				return pending
			}
		}
	}

	if isText(m) {
		if !utf8.Valid(data) || bytes.ContainsRune(data, 0) {
			return deny(400, "invalid_text")
		}
		signal, err := i.text(m, string(data))
		if err != nil {
			return deny(400, "malformed_or_excessive_input")
		}
		if signal != "" {
			r := blocked("suspicious_input", signal)
			if !r.Allowed {
				return r
			}
			if pending.Outcome == "" {
				pending = r
			}
		}
		if ctx.Err() != nil {
			return deny(503, "inspection_unavailable")
		}
		if !i.p.ScanBinary {
			if pending.Outcome != "" {
				return pending
			}
			return Report{Allowed: true, Status: 200, Outcome: "no_match", Reason: "no_signal_match", Scanner: "not_requested"}
		}
	}
	if i.scanner == nil {
		return deny(503, "scanner_required")
	}
	verdict, err := i.scanner.Scan(ctx, data)
	if err != nil {
		r := deny(503, "scanner_unavailable")
		r.Scanner = "unknown"
		return r
	}
	if verdict == "found" {
		r := blocked("scanner_detection", "")
		r.Scanner = "signature_found"
		return r
	}
	if pending.Outcome != "" {
		pending.Scanner = "no_match"
		return pending
	}
	return Report{Allowed: true, Status: 200, Outcome: "no_match", Reason: "scanner_no_match", Scanner: "no_match", SHA256: digest}
}

// Text heuristics inspect decoded values, not a transformed replacement body.
// At most two extra percent/entity-decoding passes catch selected encodings; this
// is not a universal canonicalizer, language parser or OWASP CRS implementation.
func (i *Inspector) value(s string) string {
	for pass := 0; pass < 3; pass++ {
		for _, rule := range i.signals {
			if rule.pattern.MatchString(s) {
				return rule.id
			}
		}
		if pass == 2 {
			break
		}
		normalized := html.UnescapeString(s)
		if decoded, err := url.PathUnescape(normalized); err == nil {
			normalized = decoded
		}
		if normalized == s {
			break
		}
		s = normalized
	}
	return ""
}
func (i *Inspector) text(media, s string) (string, error) {
	switch media {
	case "application/json":
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		tokens := 0
		signal := ""
		var walk func(int) error
		walk = func(depth int) error {
			tokens++
			if depth > 32 || tokens > 4096 {
				return errors.New("JSON complexity")
			}
			token, err := dec.Token()
			if err != nil {
				return err
			}
			if d, ok := token.(json.Delim); ok {
				switch d {
				case '{':
					seen := map[string]bool{}
					for dec.More() {
						tokens++
						if tokens > 4096 {
							return errors.New("JSON complexity")
						}
						k, err := dec.Token()
						if err != nil {
							return err
						}
						name, ok := k.(string)
						if !ok || seen[name] || strings.ContainsRune(name, 0) || strings.ContainsRune(name, utf8.RuneError) {
							return errors.New("duplicate JSON key")
						}
						seen[name] = true
						if signal == "" {
							signal = i.value(name)
						}
						if err := walk(depth + 1); err != nil {
							return err
						}
					}
					end, err := dec.Token()
					if err != nil || end != json.Delim('}') {
						return errors.New("JSON object")
					}
				case '[':
					for dec.More() {
						if err := walk(depth + 1); err != nil {
							return err
						}
					}
					end, err := dec.Token()
					if err != nil || end != json.Delim(']') {
						return errors.New("JSON array")
					}
				default:
					return errors.New("JSON delimiter")
				}
			} else if value, ok := token.(string); ok {
				if strings.ContainsRune(value, 0) || strings.ContainsRune(value, utf8.RuneError) {
					return errors.New("invalid JSON text")
				}
				if signal == "" {
					signal = i.value(value)
				}
			}
			return nil
		}
		if err := walk(0); err != nil {
			return "", err
		}
		if _, err := dec.Token(); err != io.EOF {
			return "", errors.New("trailing JSON")
		}
		return signal, nil
	case "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(s)
		if err != nil || len(values) > 256 {
			return "", errors.New("invalid form")
		}
		signal := ""
		for name, vs := range values {
			if len(vs) != 1 {
				return "", errors.New("ambiguous repeated parameter")
			}
			for _, v := range []string{name, vs[0]} {
				if !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
					return "", errors.New("invalid parameter")
				}
				if signal == "" {
					signal = i.value(v)
				}
			}
		}
		return signal, nil
	default:
		return i.value(s), nil
	}
}
func executable(b []byte) bool {
	return bytes.HasPrefix(b, []byte{0x7f, 'E', 'L', 'F'}) || bytes.HasPrefix(b, []byte("MZ")) || bytes.HasPrefix(b, []byte("#!")) ||
		(len(b) >= 4 && (bytes.Equal(b[:4], []byte{0xfe, 0xed, 0xfa, 0xce}) || bytes.Equal(b[:4], []byte{0xce, 0xfa, 0xed, 0xfe}) || bytes.Equal(b[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}) || bytes.Equal(b[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}) || bytes.Equal(b[:4], []byte{0xca, 0xfe, 0xba, 0xbe})))
}
func archive(b []byte) bool {
	for _, magic := range [][]byte{[]byte("PK\x03\x04"), []byte("PK\x05\x06"), []byte("PK\x07\x08"), {0x1f, 0x8b}, []byte("7z\xbc\xaf\x27\x1c"), []byte("Rar!"), []byte("BZh"), {0xfd, '7', 'z', 'X', 'Z', 0}} {
		if bytes.HasPrefix(b, magic) {
			return true
		}
	}
	return len(b) >= 262 && string(b[257:262]) == "ustar"
}

// Middleware buffers and checks the full body before calling next, then restores
// the exact bytes. Compressed/multipart/XML requests are rejected, not skipped.
// It must precede body-consuming business middleware; set net/http server-level
// header/read limits too. Use authentication/admission before this costlier stage.
func (i *Inspector) Middleware(next http.Handler) http.Handler {
	if next == nil {
		panic("inspection: handler required")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		result := deny(503, "inspection_unavailable")
		defer func() { i.record(result) }()
		reject := func(v Report) {
			result = v
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(v.Status)
			_, _ = w.Write([]byte("{\"error\":\"request_not_permitted\"}\n"))
		}
		select {
		case i.slots <- struct{}{}:
			defer func() { <-i.slots }()
		default:
			reject(deny(503, "inspection_busy"))
			return
		}
		if len(r.Header.Values("Content-Type")) > 1 || len(r.Header.Values("Content-Encoding")) > 1 || !utf8.ValidString(r.URL.Path) || strings.ContainsRune(r.URL.Path, 0) {
			reject(deny(400, "ambiguous_request_metadata"))
			return
		}
		if r.Header.Get("Content-Encoding") != "" {
			reject(deny(415, "unsupported_encoding"))
			return
		}
		if len(r.URL.RawQuery) > 8192 || len(r.URL.Path) > 8192 {
			reject(deny(413, "request_target_too_large"))
			return
		}
		signal, err := i.text("application/x-www-form-urlencoded", r.URL.RawQuery)
		if err != nil {
			reject(deny(400, "invalid_query"))
			return
		}
		if signal == "" {
			signal = i.value(r.URL.Path)
		}
		pending := Report{}
		if signal != "" {
			pending = i.observe(Report{Status: 403, Outcome: "blocked", Reason: "suspicious_input", Signal: signal, Scanner: "not_run"})
			if !pending.Allowed {
				reject(pending)
				return
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), i.p.Timeout)
		defer cancel()
		body := []byte(nil)
		if r.Body != nil && r.Body != http.NoBody {
			// Fail closed if a wrapping ResponseWriter hides deadline support. Such
			// wrappers should implement Unwrap() for http.ResponseController.
			control := http.NewResponseController(w)
			deadline, _ := ctx.Deadline()
			if err := control.SetReadDeadline(deadline); err != nil {
				reject(deny(503, "read_deadline_unavailable"))
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, int64(i.p.MaxBytes))
			source := r.Body
			stop := context.AfterFunc(ctx, func() { _ = source.Close() })
			var readErr error
			body, readErr = io.ReadAll(source)
			stop()
			_ = source.Close()
			if readErr != nil {
				var tooLarge *http.MaxBytesError
				if errors.As(readErr, &tooLarge) {
					reject(deny(413, "body_too_large"))
				} else {
					reject(deny(400, "body_read_failed"))
				}
				return
			}
			if err := control.SetReadDeadline(time.Time{}); err != nil {
				reject(deny(503, "read_deadline_unavailable"))
				return
			}
		}
		if r.ContentLength >= 0 && r.ContentLength != int64(len(body)) {
			reject(deny(400, "body_length_mismatch"))
			return
		}
		if len(body) > 0 || r.Header.Get("Content-Type") != "" || i.p.ScanBinary {
			result = i.check(ctx, body, r.Header.Get("Content-Type"))
		} else {
			result = Report{Allowed: true, Status: 200, Outcome: "no_match", Reason: "no_body", Scanner: "not_requested"}
		}
		if !result.Allowed {
			reject(result)
			return
		}
		if ctx.Err() != nil {
			reject(deny(503, "inspection_unavailable"))
			return
		}
		// net/http.ParseForm combines body and query values. Validating each
		// source independently must not permit conflicting interpretations later.
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if media == "application/x-www-form-urlencoded" && overlappingParameters(r.URL.RawQuery, body) {
			reject(deny(400, "ambiguous_parameters"))
			return
		}
		if pending.Outcome != "" && result.Outcome != "would_block" {
			pending.Scanner, pending.SHA256 = result.Scanner, result.SHA256
			result = pending
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		next.ServeHTTP(w, r)
	})
}

// Inputs have already passed individual form validation. Compare decoded names,
// not raw spellings: x and %78 refer to the same downstream parameter.
func overlappingParameters(query string, body []byte) bool {
	if query == "" || len(body) == 0 {
		return false
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return true
	}
	for rest := string(body); rest != ""; {
		var part string
		part, rest, _ = strings.Cut(rest, "&")
		if part == "" {
			continue
		}
		name, _, _ := strings.Cut(part, "=")
		decoded, err := url.QueryUnescape(name)
		if err != nil {
			return true
		}
		if _, exists := q[decoded]; exists {
			return true
		}
	}
	return false
}
