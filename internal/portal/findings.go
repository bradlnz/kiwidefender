package portal

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/bradlnz/kiwidefender/internal/model"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/bradlnz/kiwidefender/internal/scanner"
)

type Finding struct {
	Snippet        *scanner.CodeSnippet `json:"snippet,omitempty"`
	Category       string               `json:"category,omitempty"`
	ID             string               `json:"id"`
	Advisory       string               `json:"advisory"`
	Severity       string               `json:"severity"`
	SeveritySource string               `json:"severity_source"`
	Package        string               `json:"package"`
	PackagePath    string               `json:"package_path,omitempty"`
	Installed      string               `json:"installed"`
	Fixed          string               `json:"fixed,omitempty"`
	Title          string               `json:"title"`
	URL            string               `json:"url,omitempty"`
	Target         string               `json:"target"`
	Artifact       string               `json:"artifact"`
	ApplianceID    string               `json:"appliance_id"`
	Tags           map[string]string    `json:"tags,omitempty"`
	Status         string               `json:"status"`
}
type Scan struct {
	Kubernetes     *model.Kubernetes     `json:"kubernetes,omitempty"`
	Code           *scanner.CodeAnalysis `json:"code,omitempty"`
	Format         string                `json:"format,omitempty"`
	ID             string                `json:"id"`
	Artifact       string                `json:"artifact"`
	ArtifactType   string                `json:"artifact_type"`
	ApplianceID    string                `json:"appliance_id,omitempty"`
	ImageID        string                `json:"image_id,omitempty"`
	ScannedAt      time.Time             `json:"scanned_at"`
	ReceivedAt     time.Time             `json:"received_at"`
	Source         string                `json:"source"`
	ScannerVersion string                `json:"scanner_version,omitempty"`
	Tags           map[string]string     `json:"tags,omitempty"`
	Packages       int                   `json:"packages"`
	Warnings       []string              `json:"warnings,omitempty"`
	Findings       []Finding             `json:"findings"`
	Inventory      []scanner.Package     `json:"inventory,omitempty"`
	Coverage       string                `json:"coverage,omitempty"`
	Updates        *scanner.Updates      `json:"updates,omitempty"`
}

const maxScanFindings = 10000

func ParseReport(b []byte, applianceID string) (Scan, error) {
	fail := func() (Scan, error) {
		return Scan{}, errors.New("expected a KiwiDefender scan/v1 report within ingestion limits")
	}
	if len(b) > 8<<20 {
		return fail()
	}
	var scan Scan
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&scan) != nil || decoder.Decode(&struct{}{}) != io.EOF || scan.Format != "kiwidefender.scan/v1" || (scan.Source != "kiwidefender_osv" && !(scan.Source == "kiwidefender_code" && scan.ArtifactType == "repository") && !(scan.Source == "kiwidefender_kubernetes" && scan.ArtifactType == "kubernetes_resource") && !(scan.Source == "kiwidefender_trivy" && scan.ArtifactType == "kubernetes_resource")) || scan.ID != "" || scan.ApplianceID != "" || !scan.ReceivedAt.IsZero() || applianceID == "" || len(applianceID) > 128 || scan.Artifact == "" || len(scan.Artifact) > 512 || !validArtifactType(scan.ArtifactType) || len(scan.ImageID) > 256 || scan.ScannedAt.IsZero() || scan.ScannedAt.After(time.Now().Add(5*time.Minute)) || len(scan.ScannerVersion) > 64 || scan.Packages < 0 || scan.Packages > 10000 || len(scan.Tags) > 32 || len(scan.Warnings) > 32 || len(scan.Findings) > maxScanFindings || (scan.Packages == 0 && len(scan.Findings) > 0 && scan.ArtifactType != "repository" && scan.ArtifactType != "kubernetes_resource") {
		return fail()
	}
	if scan.Source == "kiwidefender_kubernetes" && scan.Kubernetes == nil {
		return fail()
	}
	if k := scan.Kubernetes; k != nil {
		if scan.Source != "kiwidefender_kubernetes" || k.Validate(time.Now()) != nil || scan.Artifact != k.Artifact() || scan.Tags["cluster"] != k.Cluster || scan.Tags["namespace"] != k.Namespace || scan.Tags["kind"] != strings.ToLower(k.Kind) {
			return fail()
		}
	}
	scan.ApplianceID = label(applianceID, 128)
	if scan.Code != nil && (scan.ArtifactType != "repository" || scanner.ValidateCodeAnalysis(scan.Code) != nil) {
		return fail()
	}
	if len(scan.Inventory) > 10000 || scan.Inventory != nil && len(scan.Inventory) != scan.Packages {
		return fail()
	}
	if scan.Coverage != "" && scan.Coverage != "complete" && scan.Coverage != "partial" && scan.Coverage != "unavailable" {
		return fail()
	}
	for _, p := range scan.Inventory {
		if p.Name == "" || p.Version == "" || len(p.Name) > 256 || len(p.Version) > 256 || len(p.Target) > 512 || len(p.Manager) > 32 || len(p.Ecosystem) > 128 || len(p.Architecture) > 64 || len(p.SourceName) > 256 || len(p.SourceVersion) > 256 {
			return fail()
		}
	}
	if u := scan.Updates; u != nil {
		if scan.ArtifactType != "linux_host" || (u.Status != "available" && u.Status != "unavailable") || u.CheckedAt.IsZero() || u.CheckedAt.After(time.Now().Add(5*time.Minute)) || len(u.Source) > 128 || len(u.Warning) > 512 || len(u.Packages) > 10000 || u.Status == "unavailable" && len(u.Packages) != 0 {
			return fail()
		}
		installed := map[string]bool{}
		for _, p := range scan.Inventory {
			installed[p.Manager+"\x00"+p.Name+"\x00"+p.Version] = true
		}
		seen := map[string]bool{}
		for _, p := range u.Packages {
			key := p.Manager + "\x00" + p.Name + "\x00" + p.Installed
			if !installed[key] || seen[key] || p.Available == "" || len(p.Available) > 256 || label(p.Available, 256) != p.Available || !osPackage(scanner.Package{Manager: p.Manager}) {
				return fail()
			}
			seen[key] = true
		}
	}
	scan.Artifact = label(scan.Artifact, 512)
	scan.ScannerVersion = label(scan.ScannerVersion, 64)
	scan.ReceivedAt = time.Now().UTC()
	for key, value := range scan.Tags {
		if !validTagKey(key) || value == "" || len(value) > 128 || label(value, 128) != value {
			return fail()
		}
	}
	for i, warning := range scan.Warnings {
		if len(warning) > 512 {
			return fail()
		}
		scan.Warnings[i] = label(warning, 512)
	}
	seen := map[string]bool{}
	findings := scan.Findings[:0]
	for _, f := range scan.Findings {
		if scanner.ValidateCodeSnippet(f.Snippet) != nil || (f.Snippet != nil && (scan.ArtifactType != "repository" || f.Installed != "working-tree")) {
			return fail()
		}
		if f.Category != "" && f.Category != "security" && f.Category != "reliability" && f.Category != "maintainability" {
			return fail()
		}
		if f.ID != "" || f.Status != "" || f.Artifact != "" || f.ApplianceID != "" || len(f.Tags) > 0 || f.Advisory == "" || f.Package == "" || len(f.Advisory) > 128 || len(f.Package) > 256 || len(f.PackagePath) > 512 || len(f.Installed) > 256 || len(f.Target) > 512 {
			return fail()
		}
		f.Advisory = label(f.Advisory, 128)
		f.Package = label(f.Package, 256)
		f.PackagePath = label(f.PackagePath, 512)
		f.Installed = label(f.Installed, 256)
		f.Fixed = label(f.Fixed, 256)
		f.Title = label(f.Title, 512)
		f.Target = label(f.Target, 512)
		f.SeveritySource = label(f.SeveritySource, 64)
		f.Severity = strings.ToUpper(f.Severity)
		if severity(f.Severity) == 6 {
			f.Severity = "UNKNOWN"
		}
		f.URL = advisoryURL(f.URL)
		f.Artifact = scan.Artifact
		f.ApplianceID = scan.ApplianceID
		f.Tags = scan.Tags
		f.Status = "open"
		f.ID = hashID(scan.ApplianceID, scan.Artifact, scan.ArtifactType, f.Target, f.Package, f.PackagePath, f.Installed, f.Advisory)
		if !seen[f.ID] {
			findings = append(findings, f)
			seen[f.ID] = true
		}
	}
	scan.Findings = findings
	sort.Slice(scan.Findings, func(i, j int) bool { return scan.Findings[i].ID < scan.Findings[j].ID })
	normalizedScan := scan
	normalizedScan.ReceivedAt = time.Time{}
	normalized, _ := json.Marshal(normalizedScan)
	scan.ID = hashID(string(normalized))
	return scan, nil
}

func validTagKey(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for i, c := range value {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' || i == 0 && c >= '0' && c <= '9' {
			return false
		}
	}
	return true
}

func validArtifactType(value string) bool {
	return value == "kubernetes_resource" || value == "repository" || value == "go_module" || value == "linux_host" || value == "container_image"
}
func severity(s string) int {
	switch s {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	case "UNKNOWN":
		return 4
	case "NONE":
		return 5
	}
	return 6
}
func label(s string, n int) string {
	var b strings.Builder
	for _, c := range s {
		if unicode.IsControl(c) {
			c = ' '
		}
		if b.Len()+len(string(c)) > n {
			break
		}
		b.WriteRune(c)
	}
	return b.String()
}
func advisoryURL(value string) string {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.User != nil || len(value) > 1024 || u.Port() != "" {
		return ""
	}
	switch strings.ToLower(u.Hostname()) {
	case "nvd.nist.gov", "osv.dev", "github.com", "access.redhat.com", "security-tracker.debian.org", "ubuntu.com", "security.archlinux.org":
		return u.String()
	}
	return ""
}
func (s *Store) ApplyScan(scan Scan) (bool, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.data
	next.Scans = append([]Scan(nil), s.data.Scans...)
	next.Triage = map[string]string{}
	replacement := -1
	total := len(scan.Findings)
	packages := len(scan.Inventory)
	for i, old := range next.Scans {
		if old.ID == scan.ID {
			return false, nil
		}
		if old.ApplianceID == scan.ApplianceID && old.Artifact == scan.Artifact && old.ArtifactType == scan.ArtifactType {
			if !scan.ScannedAt.IsZero() && !old.ScannedAt.IsZero() && scan.ScannedAt.Before(old.ScannedAt) {
				return false, ErrOlderScan
			}
			replacement = i
		} else {
			total += len(old.Findings)
			packages += len(old.Inventory)
		}
	}
	if total > maxFindings || packages > maxPackages || (replacement < 0 && len(next.Scans) >= maxScans) {
		return false, errors.New("scan storage limit reached")
	}
	if replacement >= 0 {
		old := next.Scans[replacement]
		changes := patchChanges(old, scan)
		old.Inventory = nil
		old.Findings = nil
		body, _ := json.Marshal(old)
		next.Records = append(append([]Document(nil), next.Records...), Document{ID: old.ID, Kind: "scan.history", ApplianceID: old.ApplianceID, Tags: old.Tags, ObservedAt: old.ScannedAt, ReceivedAt: old.ReceivedAt, Data: body})
		next.Records = append(next.Records, changes...)
		next.Scans[replacement] = scan
	} else {
		next.Scans = append(next.Scans, scan)
	}
	next.Records = retained(next.Records, time.Now())
	for _, sc := range next.Scans {
		for _, f := range sc.Findings {
			if status, ok := s.data.Triage[f.ID]; ok {
				next.Triage[f.ID] = status
			}
		}
	}
	next.Audit = append(append([]Audit(nil), next.Audit...), Audit{At: time.Now().UTC(), Action: "scan.updated", Object: scan.ID})
	if len(next.Audit) > 500 {
		next.Audit = next.Audit[len(next.Audit)-500:]
	}
	if err := s.saveState(next); err != nil {
		return false, err
	}
	s.publishState(next)
	return true, nil
}
func (s *Store) Findings() ([]Finding, []Scan, []Audit) {
	return s.viewFindings("")
}

// viewFindings keeps unrelated inventory and source analysis out of tab responses.
func (s *Store) viewFindings(view string) ([]Finding, []Scan, []Audit) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []Finding{}
	scans := []Scan{}
	kind := map[string]string{"kubernetes": "kubernetes_resource", "patches": "linux_host", "code": "repository"}[view]
	for _, sc := range s.data.Scans {
		if kind != "" && sc.ArtifactType != kind {
			continue
		}
		if view != "" && view != "overview" && view != "findings" && kind == "" {
			continue
		}
		for _, f := range sc.Findings {
			if view == "findings" {
				break // Findings are fetched through the paginated search API.
			}
			if value, ok := s.data.Triage[f.ID]; ok {
				f.Status = value
			}
			f.Snippet = nil // Source context is fetched only when a finding is opened.
			out = append(out, f)
		}
		// Scan summaries do not double the finding payload.
		sc.Findings = nil
		sc.Inventory = nil
		if view != "" && view != "code" {
			sc.Code = nil
		}
		if view != "" && view != "patches" {
			sc.Updates = nil
		}
		scans = append(scans, sc)
	}
	sort.Slice(out, func(i, j int) bool {
		if severity(out[i].Severity) != severity(out[j].Severity) {
			return severity(out[i].Severity) < severity(out[j].Severity)
		}
		return out[i].ID < out[j].ID
	})
	var audit []Audit
	if view == "" || view == "audit" {
		audit = append([]Audit(nil), s.data.Audit...)
	}
	return out, scans, audit
}
func (s *Store) Finding(id string) (Finding, bool) {
	fs, _, _ := s.Findings()
	for _, f := range fs {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}
func (s *Store) Triage(id, status string) error {
	return s.TriageAs(id, status, "")
}

func (s *Store) TriageAs(id, status, actor string) error {
	if status != "open" && status != "investigating" && status != "accepted_risk" && status != "resolved" {
		return errors.New("invalid triage status")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	exists := false
	for _, scan := range s.data.Scans {
		for _, f := range scan.Findings {
			if f.ID == id {
				exists = true
			}
		}
	}
	if !exists {
		return errors.New("finding not found")
	}
	next := map[string]string{}
	for k, v := range s.data.Triage {
		next[k] = v
	}
	next[id] = status
	nextState := s.data
	nextState.Triage = next
	nextState.Audit = append(append([]Audit(nil), nextState.Audit...), Audit{At: time.Now().UTC(), Action: "finding." + status, Object: id, Actor: actor})
	if len(nextState.Audit) > 500 {
		nextState.Audit = nextState.Audit[len(nextState.Audit)-500:]
	}
	return s.commitFleet(nextState)
}

// CodeSnippet returns only stored, bounded context; never opens a client-supplied path.
func (s *Store) CodeSnippet(id string) (*scanner.CodeSnippet, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, scan := range s.data.Scans {
		for _, f := range scan.Findings {
			if f.ID == id {
				if f.Snippet == nil {
					return nil, true
				}
				snippet := *f.Snippet
				return &snippet, true
			}
		}
	}
	return nil, false
}
