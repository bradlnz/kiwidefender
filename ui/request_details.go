package main

var requestTabs = [][2]string{{"overview", "Overview"}, {"headers", "Headers"}, {"body", "Body"}, {"evidence", "Evidence"}}

func (m *ModalData) RequestTabIndex(tab string) string {
	if m.RequestTab == tab {
		return "0"
	}
	return "-1"
}

func (m *ModalData) RequestCaptured(part string) bool {
	status := m.Request.Text(part + "_status")
	return status == "captured" || (part == "headers" && status == "partial")
}

func (m *ModalData) RequestStatus(part string) string {
	switch m.Request.Text(part + "_status") {
	case "captured":
		return "Selected evidence supplied by instrumentation. Credential headers and common sensitive fields are masked. Exporters must redact application-specific data; this may not be the complete request."
	case "partial":
		return "Partial capture: some headers exceeded the retention limits or were invalid. Sensitive header values are redacted."
	case "size_limit":
		return "Not retained: exported evidence exceeded the 8 KiB limit."
	case "depth_limit":
		return "Not retained: JSON exceeded the nesting limit."
	case "invalid_json":
		return "Not retained: this field requires valid JSON in the request-evidence format."
	default:
		return "Not captured. Enable selected, redacted request capture in your application instrumentation or exporter. Earlier events cannot be reconstructed."
	}
}
