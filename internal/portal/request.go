package portal

import (
	"encoding/json"

	"github.com/bradlnz/kiwidefender/internal/model"
	"go.opentelemetry.io/collector/pdata/pcommon"
)

func otelRequest(attrs pcommon.Map) *model.RequestEvidence {
	enabled, ok := attrs.Get("kiwidefender.request.capture")
	if !ok || enabled.Type() != pcommon.ValueTypeBool || !enabled.Bool() {
		return nil
	}
	r := &model.RequestEvidence{}
	if headers, ok := attrs.Get("kiwidefender.request.headers"); ok {
		r.HeadersStatus = "invalid_json"
		if headers.Type() == pcommon.ValueTypeStr {
			if len(headers.Str()) > 8192 {
				r.HeadersStatus = "size_limit"
			} else if err := json.Unmarshal([]byte(headers.Str()), &r.Headers); err != nil {
				r.Headers = nil
			}
		}
	}
	if body, ok := attrs.Get("kiwidefender.request.body"); ok {
		if body.Type() == pcommon.ValueTypeStr {
			r.Body = json.RawMessage(body.Str())
		} else {
			r.BodyStatus = "invalid_json"
		}
	}
	return model.SanitizeRequest(r)
}
