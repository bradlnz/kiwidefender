package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/bradlnz/kiwidefender/internal/model"
)

// Decode only metadata we use. Bodies, prompts, arguments, output and account
// details are never copied into a call or written to the collector's log.
type otlpAttribute struct {
	Key   string `json:"key"`
	Value struct {
		String *string         `json:"stringValue"`
		Int    json.RawMessage `json:"intValue"`
		Bool   *bool           `json:"boolValue"`
	} `json:"value"`
}

func otlpCalls(dec *json.Decoder) ([]model.Call, int, error) {
	var request struct {
		Resources []struct {
			Scopes []struct {
				Logs []struct {
					At         json.RawMessage `json:"timeUnixNano"`
					EventName  string          `json:"eventName"`
					Attributes []otlpAttribute `json:"attributes"`
				} `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	if err := dec.Decode(&request); err != nil {
		return nil, 0, err
	}
	calls := []model.Call{}
	count := 0
	for _, resource := range request.Resources {
		for _, scope := range resource.Scopes {
			for _, log := range scope.Logs {
				count++
				if count > 512 || len(log.Attributes) > 256 {
					return nil, count, errors.New("OTLP batch exceeds limits")
				}
				attrs := map[string]string{}
				for _, a := range log.Attributes {
					if a.Key == "error.message" && a.Value.String != nil && *a.Value.String != "" {
						attrs["failed"] = "true"
					}
					switch a.Key {
					case "event.name", "event.kind", "conversation.id", "call_id", "tool_name", "tool_namespace", "model", "duration_ms", "success", "http.response.status_code", "input_token_count", "output_token_count":
						value := ""
						if a.Value.String != nil {
							value = *a.Value.String
						} else if a.Value.Bool != nil {
							value = strconv.FormatBool(*a.Value.Bool)
						} else {
							value = strings.Trim(string(a.Value.Int), "\"")
						}
						if !safeLabel(value) {
							return nil, count, errors.New("invalid OTLP metadata")
						}
						attrs[a.Key] = value
					}
				}
				name := attrs["event.name"]
				if name == "" {
					name = log.EventName
				}
				operation := ""
				switch name {
				case "codex.tool_result":
					operation = "execute_tool"
				case "codex.sse_event", "codex.websocket_event":
					if attrs["event.kind"] == "response.completed" {
						operation = "chat"
					}
				}
				if operation == "" {
					continue
				}
				if attrs["conversation.id"] == "" {
					return nil, count, errors.New("missing Codex conversation identity")
				}
				ns, err := strconv.ParseInt(strings.Trim(string(log.At), "\""), 10, 64)
				if err != nil || ns <= 0 {
					return nil, count, errors.New("invalid OTLP timestamp")
				}
				end := time.Unix(0, ns).UTC()
				duration := int64(0)
				if value := attrs["duration_ms"]; value != "" {
					duration, err = strconv.ParseInt(value, 10, 64)
					if err != nil || duration < 0 || duration > 86400000 {
						return nil, count, errors.New("invalid OTLP duration")
					}
				}
				// Log records do not reliably carry call-specific trace/span IDs.
				// Hash stable event metadata to deduplicate exporter retries.
				trace := sha256.Sum256([]byte("codex\x00" + attrs["conversation.id"]))
				span := sha256.Sum256([]byte(name + "\x00" + attrs["conversation.id"] + "\x00" + attrs["call_id"] + "\x00" + strconv.FormatInt(ns, 10)))
				call := model.Call{TraceID: hex.EncodeToString(trace[:16]), SpanID: hex.EncodeToString(span[:8]), Operation: operation, Name: name, Agent: "codex", Model: attrs["model"], StartedAt: end.Add(-time.Duration(duration) * time.Millisecond), EndedAt: end, Status: "ok"}
				if operation == "execute_tool" {
					call.Tool = attrs["tool_name"]
					if prefix := attrs["tool_namespace"]; prefix != "" {
						call.Tool = prefix + "." + call.Tool
					}
					if call.Tool == "" || (attrs["success"] != "true" && attrs["success"] != "false") {
						return nil, count, errors.New("tool result lacks name or outcome")
					}
				}
				if attrs["success"] == "false" || attrs["failed"] == "true" {
					call.Status = "error"
				}
				for key, dest := range map[string]**int64{"input_token_count": &call.InputTokens, "output_token_count": &call.OutputTokens} {
					if value := attrs[key]; value != "" {
						n, err := strconv.ParseInt(value, 10, 64)
						if err != nil || n < 0 {
							return nil, count, errors.New("invalid OTLP token count")
						}
						*dest = &n
					}
				}
				if err := Validate(call, time.Now()); err != nil {
					return nil, count, err
				}
				calls = append(calls, call)
			}
		}
	}
	return calls, count, nil
}
