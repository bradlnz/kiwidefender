package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/bradlnz/kiwidefender/internal/model"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const Format = "kiwidefender.scan/v1"

type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Ecosystem     string `json:"ecosystem,omitempty"`
	Target        string `json:"target"`
	Manager       string `json:"manager,omitempty"`
	Architecture  string `json:"architecture,omitempty"`
	SourceName    string `json:"source_name,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

type Finding struct {
	Snippet        *CodeSnippet `json:"snippet,omitempty"`
	Category       string       `json:"category,omitempty"`
	Advisory       string       `json:"advisory"`
	Severity       string       `json:"severity"`
	SeveritySource string       `json:"severity_source"`
	Package        string       `json:"package"`
	Installed      string       `json:"installed"`
	Fixed          string       `json:"fixed,omitempty"`
	Title          string       `json:"title"`
	URL            string       `json:"url,omitempty"`
	Target         string       `json:"target"`
}

type Report struct {
	Kubernetes     *model.Kubernetes `json:"kubernetes,omitempty"`
	Code           *CodeAnalysis     `json:"code,omitempty"`
	Format         string            `json:"format"`
	Artifact       string            `json:"artifact"`
	ArtifactType   string            `json:"artifact_type"`
	ImageID        string            `json:"image_id,omitempty"`
	ScannedAt      time.Time         `json:"scanned_at"`
	Source         string            `json:"source"`
	ScannerVersion string            `json:"scanner_version"`
	Tags           map[string]string `json:"tags,omitempty"`
	Packages       int               `json:"packages"`
	Inventory      []Package         `json:"inventory,omitempty"`
	Coverage       string            `json:"coverage,omitempty"`
	Updates        *Updates          `json:"updates,omitempty"`
	Warnings       []string          `json:"warnings,omitempty"`
	Findings       []Finding         `json:"findings"`
}

func ParseModules(data []byte) (string, []Package, []string, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	artifact := ""
	modules := []Package{}
	warnings := []string{}
	seen := map[string]bool{}
	for {
		var item struct {
			Path, Version string
			Main          bool
			Replace       *struct{ Path, Version string }
		}
		if err := decoder.Decode(&item); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return "", nil, nil, fmt.Errorf("parse go module inventory: %w", err)
		}
		if item.Main {
			artifact = item.Path
			continue
		}
		if item.Replace != nil {
			item.Path, item.Version = item.Replace.Path, item.Replace.Version
		}
		if item.Path == "" || item.Version == "" {
			warnings = append(warnings, "skipped an unversioned local replacement")
			continue
		}
		if len(item.Path) > 256 || len(item.Version) > 256 {
			return "", nil, nil, errors.New("Go module name or version exceeds scan limits")
		}
		key := item.Path + "@" + item.Version
		if !seen[key] {
			modules = append(modules, Package{Name: item.Path, Version: item.Version, Ecosystem: "Go", Target: "go.mod"})
			seen[key] = true
		}
		if len(modules) > 512 {
			return "", nil, nil, errors.New("Go module inventory exceeds 512 packages")
		}
	}
	if artifact == "" || len(artifact) > 512 {
		return "", nil, nil, errors.New("Go module inventory has no main module")
	}
	return artifact, modules, warnings, nil
}

func Scan(ctx context.Context, client *http.Client, endpoint, artifact, version string, packages []Package, warnings []string) (Report, error) {
	return ScanPackages(ctx, client, endpoint, artifact, "go_module", "", version, packages, warnings)
}

func ScanPackages(ctx context.Context, client *http.Client, endpoint, artifact, artifactType, imageID, version string, packages []Package, warnings []string) (Report, error) {
	if len(packages) > 10000 {
		return Report{}, errors.New("package inventory exceeds 10,000 packages")
	}
	report := Report{Format: Format, Artifact: artifact, ArtifactType: artifactType, ImageID: imageID, ScannedAt: time.Now().UTC(), Source: "kiwidefender_osv", ScannerVersion: version, Packages: len(packages), Inventory: packages, Coverage: "complete", Warnings: warnings, Findings: []Finding{}}
	queryable := []Package{}
	for _, pkg := range packages {
		if pkg.Ecosystem != "" {
			queryable = append(queryable, pkg)
		} else {
			report.Coverage = "partial"
		}
	}
	if len(packages) == 0 {
		report.Coverage = "unavailable"
	}
	if len(warnings) > 0 {
		report.Coverage = "partial"
	}
	if len(queryable) != len(packages) {
		report.Warnings = append(report.Warnings, "Inventory retained; vulnerability matching unavailable for some package ecosystems")
	}
	packages = queryable
	if len(packages) == 0 {
		return report, nil
	}
	type query struct {
		Version   string `json:"version"`
		PageToken string `json:"page_token,omitempty"`
		Package   struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
	}
	type occurrence struct {
		id  string
		pkg Package
	}
	occurrences := []occurrence{}
	for start := 0; start < len(packages); start += 512 {
		end := min(start+512, len(packages))
		chunk := packages[start:end]
		payload := struct {
			Queries []query `json:"queries"`
		}{Queries: make([]query, len(chunk))}
		for i, pkg := range chunk {
			if pkg.SourceName != "" {
				pkg.Name = pkg.SourceName
			}
			if pkg.SourceVersion != "" {
				pkg.Version = pkg.SourceVersion
			}
			payload.Queries[i].Version = pkg.Version
			payload.Queries[i].Package.Name = pkg.Name
			payload.Queries[i].Package.Ecosystem = pkg.Ecosystem
		}
		seenTokens := make([]map[string]bool, len(chunk))
		seenAdvisories := make([]map[string]bool, len(chunk))
		indices := make([]int, len(chunk))
		for i := range chunk {
			indices[i] = i
			seenTokens[i] = map[string]bool{}
			seenAdvisories[i] = map[string]bool{}
		}
		for page := 0; len(payload.Queries) > 0; page++ {
			if page >= 100 {
				return Report{}, errors.New("OSV pagination exceeded 100 pages; refusing incomplete scan")
			}
			var batch struct {
				Results []struct {
					Vulns []struct {
						ID string `json:"id"`
					} `json:"vulns"`
					Next string `json:"next_page_token"`
				} `json:"results"`
			}
			if err := request(ctx, client, http.MethodPost, endpoint+"/v1/querybatch", payload, &batch); err != nil {
				return Report{}, err
			}
			if len(batch.Results) != len(payload.Queries) {
				return Report{}, errors.New("OSV returned an incomplete package result set")
			}
			nextQueries := []query{}
			nextIndices := []int{}
			for i, result := range batch.Results {
				index := indices[i]
				for _, advisory := range result.Vulns {
					if advisory.ID == "" || len(advisory.ID) > 128 {
						return Report{}, errors.New("OSV returned an invalid advisory identifier")
					}
					if !seenAdvisories[index][advisory.ID] {
						occurrences = append(occurrences, occurrence{advisory.ID, chunk[index]})
						seenAdvisories[index][advisory.ID] = true
					}
				}
				if result.Next != "" {
					if len(result.Next) > 4096 || seenTokens[index][result.Next] {
						return Report{}, errors.New("OSV returned invalid or repeated pagination token")
					}
					seenTokens[index][result.Next] = true
					q := payload.Queries[i]
					q.PageToken = result.Next
					nextQueries = append(nextQueries, q)
					nextIndices = append(nextIndices, index)
				}
			}
			payload.Queries, indices = nextQueries, nextIndices
		}
	}
	ids := []string{}
	seen := map[string]bool{}
	for _, occurrence := range occurrences {
		if !seen[occurrence.id] {
			ids = append(ids, occurrence.id)
			seen[occurrence.id] = true
		}
	}
	// Large host inventories need bounded parallel lookups to finish a scan cycle.
	lookupCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	details := make([]vulnerability, len(ids))
	var wg sync.WaitGroup
	var errorMu sync.Mutex
	var lookupErr error
	for worker := 0; worker < min(8, len(ids)); worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := worker; i < len(ids); i += 8 {
				err := request(lookupCtx, client, http.MethodGet, endpoint+"/v1/vulns/"+url.PathEscape(ids[i]), nil, &details[i])
				if err == nil && details[i].ID != ids[i] {
					err = errors.New("OSV advisory response identity mismatch")
				}
				if err != nil {
					errorMu.Lock()
					if lookupErr == nil {
						lookupErr = err
					}
					errorMu.Unlock()
					cancel()
					return
				}
			}
		}()
	}
	wg.Wait()
	if lookupErr != nil {
		return Report{}, lookupErr
	}
	byID := make(map[string]vulnerability, len(details))
	for _, item := range details {
		byID[item.ID] = item
	}
	for _, occurrence := range occurrences {
		item := byID[occurrence.id]
		rating, source := item.severity(occurrence.pkg)
		report.Findings = append(report.Findings, Finding{Advisory: item.ID, Severity: rating, SeveritySource: source, Package: occurrence.pkg.Name, Installed: occurrence.pkg.Version, Fixed: item.fixed(occurrence.pkg), Title: item.Summary, URL: "https://osv.dev/vulnerability/" + url.PathEscape(item.ID), Target: occurrence.pkg.Target})
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		if report.Findings[i].Advisory == report.Findings[j].Advisory {
			return report.Findings[i].Package < report.Findings[j].Package
		}
		return report.Findings[i].Advisory < report.Findings[j].Advisory
	})
	return report, nil
}

type vulnerability struct {
	ID               string          `json:"id"`
	Summary          string          `json:"summary"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
	Severity         []osvSeverity   `json:"severity"`
	Affected         []struct {
		Package  struct{ Name, Ecosystem string } `json:"package"`
		Severity []osvSeverity                    `json:"severity"`
		Ranges   []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func (v vulnerability) fixed(pkg Package) string {
	if pkg.SourceName != "" {
		pkg.Name = pkg.SourceName
	}
	versions := map[string]bool{}
	for _, affected := range v.Affected {
		if affected.Package.Ecosystem != pkg.Ecosystem || affected.Package.Name != pkg.Name {
			continue
		}
		for _, r := range affected.Ranges {
			for _, event := range r.Events {
				if event.Fixed != "" {
					versions[event.Fixed] = true
				}
			}
		}
	}
	// Different release branches can have different fixes. Do not advertise an
	// arbitrary branch's version when the advisory contains multiple candidates.
	if len(versions) == 1 {
		for value := range versions {
			return value
		}
	}
	return ""
}

func request(ctx context.Context, client *http.Client, method, target string, input, output any) error {
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return err
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("advisory request failed: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("advisory request failed with HTTP %d", res.StatusCode)
	}
	if !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		return errors.New("advisory service returned a non-JSON response")
	}
	limited := io.LimitReader(res.Body, 8<<20+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read advisory response: %w", err)
	}
	if len(data) > 8<<20 {
		return errors.New("advisory response exceeds 8 MiB")
	}
	if err := json.Unmarshal(data, output); err != nil {
		return fmt.Errorf("parse advisory response: %w", err)
	}
	return nil
}
