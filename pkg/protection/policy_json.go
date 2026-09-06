package protection

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

// validPolicyJSON rejects ambiguous object names before encoding/json can merge
// or overwrite them. It checks decoded keys at every nesting level, including
// escaped aliases. Numeric policy fields use plain integer tokens in all SDKs;
// accepting rounded JavaScript numbers would break cross-language conformance.
func validPolicyJSON(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tokens := 0
	var walk func(int) bool
	walk = func(depth int) bool {
		tokens++
		if depth > 16 || tokens > 65536 {
			return false
		}
		token, err := dec.Token()
		if err != nil {
			return false
		}
		switch value := token.(type) {
		case json.Delim:
			switch value {
			case '{':
				seen := make(map[string]bool)
				for dec.More() {
					tokens++
					if tokens > 65536 {
						return false
					}
					key, err := dec.Token()
					if err != nil {
						return false
					}
					name, ok := key.(string)
					if !ok || seen[name] {
						return false
					}
					seen[name] = true
					if !walk(depth + 1) {
						return false
					}
				}
				end, err := dec.Token()
				return err == nil && end == json.Delim('}')
			case '[':
				for dec.More() {
					if !walk(depth + 1) {
						return false
					}
				}
				end, err := dec.Token()
				return err == nil && end == json.Delim(']')
			default:
				return false
			}
		case json.Number:
			return !strings.ContainsAny(string(value), ".eE")
		}
		return true
	}
	if !walk(0) {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}
