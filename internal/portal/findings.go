package portal

import (
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
)

type Finding struct {
	ID             string `json:"id"`
	Advisory       string `json:"advisory"`
	Severity       string `json:"severity"`
	SeveritySource string `json:"severity_source"`
	Package        string `json:"package"`
	PackagePath    string `json:"package_path,omitempty"`
	Installed      string `json:"installed"`
	Fixed          string `json:"fixed,omitempty"`
	Title          string `json:"title"`
	URL            string `json:"url,omitempty"`
	Target         string `json:"target"`
	Artifact       string `json:"artifact"`
	Status         string `json:"status"`
}
type Scan struct {
	ID           string    `json:"id"`
	Artifact     string    `json:"artifact"`
	ArtifactType string    `json:"artifact_type"`
	ImageID      string    `json:"image_id,omitempty"`
	ScannedAt    time.Time `json:"scanned_at"`
	ImportedAt   time.Time `json:"imported_at"`
	Source       string    `json:"source"`
	Findings     []Finding `json:"findings"`
}

// Only explicitly selected vulnerability fields are persisted. Raw reports may
// contain secrets, arbitrary descriptions and image configuration; discard them.
func ParseTrivy(b []byte) (Scan, error) {
	var raw struct {
		SchemaVersion              int
		ArtifactName, ArtifactType string
		CreatedAt                  time.Time
		Metadata                   struct{ ImageID string }
		Results                    []struct {
			Target          string
			Vulnerabilities []struct {
				VulnerabilityID, PkgName, PkgPath, InstalledVersion, FixedVersion, Severity, SeveritySource, Title, PrimaryURL string
			}
		}
	}
	fail := func() (Scan, error) {
		return Scan{}, errors.New("expected a Trivy schema-2 JSON vulnerability report within import limits")
	}
	if len(b) > 8<<20 || json.Unmarshal(b, &raw) != nil || raw.SchemaVersion != 2 || raw.ArtifactName == "" || len(raw.Results) > 2048 {
		return fail()
	}
	if len(raw.ArtifactName) > 512 || len(raw.ArtifactType) > 64 || raw.CreatedAt.After(time.Now().Add(5*time.Minute)) {
		return fail()
	}
	scan := Scan{Artifact: label(raw.ArtifactName, 512), ArtifactType: label(raw.ArtifactType, 64), ImageID: label(raw.Metadata.ImageID, 256), ScannedAt: raw.CreatedAt, ImportedAt: time.Now().UTC(), Source: "trivy_import", Findings: []Finding{}}
	seen := map[string]bool{}
	for _, result := range raw.Results {
		for _, v := range result.Vulnerabilities {
			if len(scan.Findings) >= 5000 || v.VulnerabilityID == "" || v.PkgName == "" || len(v.VulnerabilityID) > 128 || len(v.PkgName) > 256 || len(v.PkgPath) > 512 || len(v.InstalledVersion) > 256 || len(result.Target) > 512 {
				return fail()
			}
			f := Finding{Advisory: label(v.VulnerabilityID, 128), Package: label(v.PkgName, 256), PackagePath: label(v.PkgPath, 512), Installed: label(v.InstalledVersion, 256), Fixed: label(v.FixedVersion, 256), Severity: strings.ToUpper(v.Severity), SeveritySource: label(v.SeveritySource, 64), Title: label(v.Title, 512), URL: advisoryURL(v.PrimaryURL), Target: label(result.Target, 512), Artifact: scan.Artifact, Status: "open"}
			if severity(f.Severity) == 5 {
				f.Severity = "UNKNOWN"
			}
			f.ID = hashID(scan.Artifact, scan.ArtifactType, f.Target, f.Package, f.PackagePath, f.Installed, f.Advisory)
			if !seen[f.ID] {
				scan.Findings = append(scan.Findings, f)
				seen[f.ID] = true
			}
		}
	}
	sort.Slice(scan.Findings, func(i, j int) bool { return scan.Findings[i].ID < scan.Findings[j].ID })
	// Stable normalized identity: repeated imports do not grow history or reset triage.
	normalized, _ := json.Marshal(struct {
		Artifact, Type, Image string
		At                    time.Time
		Findings              []Finding
	}{scan.Artifact, scan.ArtifactType, scan.ImageID, scan.ScannedAt, scan.Findings})
	scan.ID = hashID(string(normalized))
	return scan, nil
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
	}
	return 5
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
	case "nvd.nist.gov", "osv.dev", "github.com", "access.redhat.com", "security-tracker.debian.org", "ubuntu.com", "avd.aquasec.com":
		return u.String()
	}
	return ""
}
func (s *Store) Import(scan Scan) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.data
	next.Scans = append([]Scan(nil), s.data.Scans...)
	next.Triage = map[string]string{}
	replacement := -1
	total := len(scan.Findings)
	for i, old := range next.Scans {
		if old.ID == scan.ID {
			return false, nil
		}
		if old.Artifact == scan.Artifact && old.ArtifactType == scan.ArtifactType {
			if !scan.ScannedAt.IsZero() && !old.ScannedAt.IsZero() && scan.ScannedAt.Before(old.ScannedAt) {
				return false, errors.New("report is older than the stored scan for this artifact")
			}
			replacement = i
		} else {
			total += len(old.Findings)
		}
	}
	if total > 5000 || (replacement < 0 && len(next.Scans) >= 32) {
		return false, errors.New("scan storage limit reached; delete an old scan first")
	}
	if replacement >= 0 {
		next.Scans[replacement] = scan
	} else {
		next.Scans = append(next.Scans, scan)
	}
	for _, sc := range next.Scans {
		for _, f := range sc.Findings {
			if status, ok := s.data.Triage[f.ID]; ok {
				next.Triage[f.ID] = status
			}
		}
	}
	next.Audit = append(append([]Audit(nil), next.Audit...), Audit{At: time.Now().UTC(), Action: "scan.imported", Object: scan.ID})
	if len(next.Audit) > 500 {
		next.Audit = next.Audit[len(next.Audit)-500:]
	}
	b, err := json.Marshal(next)
	if err != nil {
		return false, err
	}
	if err = s.write("state.json", b); err != nil {
		return false, err
	}
	s.data = next
	return true, nil
}
func (s *Store) Findings() ([]Finding, []Scan, []Audit) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []Finding{}
	scans := []Scan{}
	for _, sc := range s.data.Scans {
		for _, f := range sc.Findings {
			if value, ok := s.data.Triage[f.ID]; ok {
				f.Status = value
			}
			out = append(out, f)
		}
		// Scan summaries do not double the finding payload.
		sc.Findings = nil
		scans = append(scans, sc)
	}
	sort.Slice(out, func(i, j int) bool {
		if severity(out[i].Severity) != severity(out[j].Severity) {
			return severity(out[i].Severity) < severity(out[j].Severity)
		}
		return out[i].ID < out[j].ID
	})
	return out, scans, append([]Audit(nil), s.data.Audit...)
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
	if status != "open" && status != "investigating" && status != "accepted_risk" && status != "resolved" {
		return errors.New("invalid triage status")
	}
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
	old := s.data.Triage
	s.data.Triage = next
	if err := s.recordLocked("finding."+status, id); err != nil {
		s.data.Triage = old
		return err
	}
	return nil
}
func (s *Store) DeleteScan(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.data
	next := s.data
	next.Scans = []Scan{}
	next.Triage = map[string]string{}
	found := false
	for _, scan := range old.Scans {
		if scan.ID == id {
			found = true
			continue
		}
		next.Scans = append(next.Scans, scan)
		for _, f := range scan.Findings {
			if status, ok := old.Triage[f.ID]; ok {
				next.Triage[f.ID] = status
			}
		}
	}
	if !found {
		return errors.New("scan not found")
	}
	s.data = next
	if err := s.recordLocked("scan.deleted", id); err != nil {
		s.data = old
		return err
	}
	return nil
}
