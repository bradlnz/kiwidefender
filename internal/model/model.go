package model

import "time"

// MaxEventBatch bounds appliance forwarding and central event ingestion.
const MaxEventBatch = 4096

// Event is the on-disk envelope. Data contains only explicitly selected metadata.
type Event struct {
	SchemaVersion int       `json:"schema_version"`
	ID            string    `json:"id"`
	ObservedAt    time.Time `json:"observed_at"`
	BootID        string    `json:"boot_id"`
	Kind          string    `json:"kind"`
	Data          any       `json:"data"`
}

// Identity includes a PID namespace and start time to avoid PID reuse collisions.
// An SDK reports the innermost namespace PID; Process.PID is the collector's PID.
type Identity struct {
	BootID       string `json:"boot_id"`
	PIDNamespace string `json:"pid_namespace"`
	PID          int    `json:"pid"`
	StartTicks   uint64 `json:"start_ticks"`
}

type Process struct {
	Key              string      `json:"key"`
	Identity         Identity    `json:"identity"`
	PID              int         `json:"pid"`
	PPID             int         `json:"ppid"`
	Name             string      `json:"name"`
	State            string      `json:"state"`
	UID              *uint64     `json:"uid,omitempty"`
	Threads          uint64      `json:"threads"`
	CPUTicks         uint64      `json:"cpu_ticks"`
	CPUPercent       *float64    `json:"cpu_percent,omitempty"`
	RSSBytes         uint64      `json:"rss_bytes"`
	VirtualBytes     uint64      `json:"virtual_bytes"`
	ReadBytes        *uint64     `json:"read_bytes,omitempty"`
	WriteBytes       *uint64     `json:"write_bytes,omitempty"`
	PodUID           string      `json:"pod_uid,omitempty"`
	ContainerRuntime string      `json:"container_runtime,omitempty"`
	ContainerID      string      `json:"container_id,omitempty"`
	Executable       *Executable `json:"executable,omitempty"`
}

// Executable describes the file currently mapped as /proc/PID/exe. Build fields
// are embedded publisher metadata, not proof of source provenance.
type Executable struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256,omitempty"`
	GoVersion string `json:"go_version,omitempty"`
	Module    string `json:"module,omitempty"`
	Version   string `json:"version,omitempty"`
	Revision  string `json:"revision,omitempty"`
	Modified  bool   `json:"modified,omitempty"`
	Coverage  string `json:"coverage"`
}

type Call struct {
	Service          string    `json:"service,omitempty"`
	ServiceNamespace string    `json:"service_namespace,omitempty"`
	SpanKind         string    `json:"span_kind,omitempty"`
	TraceID          string    `json:"trace_id"`
	SpanID           string    `json:"span_id"`
	ParentSpanID     string    `json:"parent_span_id,omitempty"`
	Operation        string    `json:"operation"`
	Name             string    `json:"name,omitempty"`
	Agent            string    `json:"agent,omitempty"`
	Provider         string    `json:"provider,omitempty"`
	Model            string    `json:"model,omitempty"`
	Tool             string    `json:"tool,omitempty"`
	StartedAt        time.Time `json:"started_at"`
	EndedAt          time.Time `json:"ended_at"`
	Status           string    `json:"status"`
	ErrorType        string    `json:"error_type,omitempty"`
	InputTokens      *int64    `json:"input_tokens,omitempty"`
	OutputTokens     *int64    `json:"output_tokens,omitempty"`
	Attempt          int       `json:"attempt,omitempty"`
	Process          Identity  `json:"process"`
}

type RecordedCall struct {
	Call
	Request          *RequestEvidence  `json:"request,omitempty"`
	OTelAttributes   map[string]string `json:"otel_attributes,omitempty"`
	CallKey          string            `json:"call_key"`
	DurationNS       int64             `json:"duration_ns"`
	MatchedProcess   string            `json:"matched_process,omitempty"`
	MatchedContainer string            `json:"matched_container,omitempty"`
	// Correlation is a lookup of self-reported metadata, not caller attestation.
	Correlation string `json:"correlation"`
}

// Exception is selected diagnostic metadata from an OTLP event or error log.
type Exception struct {
	Service          string    `json:"service"`
	ServiceNamespace string    `json:"service_namespace,omitempty"`
	TraceID          string    `json:"trace_id,omitempty"`
	SpanID           string    `json:"span_id,omitempty"`
	At               time.Time `json:"at"`
	Type             string    `json:"type"`
	Message          string    `json:"message,omitempty"`
	StackTrace       string    `json:"stack_trace,omitempty"`
	Source           string    `json:"source"`
	Truncated        bool      `json:"truncated,omitempty"`
}
