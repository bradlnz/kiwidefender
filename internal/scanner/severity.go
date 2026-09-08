package scanner

import (
	"encoding/json"
	"fmt"
	"strings"

	cvss2 "github.com/pandatix/go-cvss/20"
	cvss30 "github.com/pandatix/go-cvss/30"
	cvss31 "github.com/pandatix/go-cvss/31"
	cvss4 "github.com/pandatix/go-cvss/40"
)

type osvSeverity struct{ Type, Score string }

// Prefer the newest valid CVSS version, then the highest base score within it.
// Package-specific scores apply only to the matching ecosystem and package.
func (v vulnerability) severity(pkg Package) (string, string) {
	if pkg.SourceName != "" {
		pkg.Name = pkg.SourceName
	}
	values := v.Severity
	for _, affected := range v.Affected {
		if affected.Package.Name == pkg.Name && affected.Package.Ecosystem == pkg.Ecosystem && len(affected.Severity) > 0 {
			values = append(append([]osvSeverity(nil), values...), affected.Severity...)
		}
	}
	bestVersion, bestScore := 0, -1.0
	for _, value := range values {
		score, version := cvssBase(value)
		if version > bestVersion || version == bestVersion && score > bestScore {
			bestVersion, bestScore = version, score
		}
	}
	if bestVersion > 0 {
		rating := "LOW"
		switch {
		case bestScore == 0 && bestVersion >= 30:
			rating = "NONE"
		case bestScore >= 9 && bestVersion >= 30:
			rating = "CRITICAL"
		case bestScore >= 7:
			rating = "HIGH"
		case bestScore >= 4:
			rating = "MEDIUM"
		}
		return rating, fmt.Sprintf("OSV CVSS %d.%d base %.1f", bestVersion/10, bestVersion%10, bestScore)
	}
	var data struct{ Severity string }
	_ = json.Unmarshal(v.DatabaseSpecific, &data)
	switch strings.ToUpper(data.Severity) {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE":
		return strings.ToUpper(data.Severity), "OSV database severity"
	case "MODERATE":
		return "MEDIUM", "OSV database severity"
	}
	return "UNKNOWN", "OSV (severity not supplied or unsupported)"
}

func cvssBase(value osvSeverity) (float64, int) {
	if len(value.Score) > 4096 {
		return -1, 0
	}
	switch value.Type {
	case "CVSS_V2":
		if c, err := cvss2.ParseVector(value.Score); err == nil {
			return c.BaseScore(), 20
		}
	case "CVSS_V3":
		if strings.HasPrefix(value.Score, "CVSS:3.0/") {
			if c, err := cvss30.ParseVector(value.Score); err == nil {
				return c.BaseScore(), 30
			}
		} else if c, err := cvss31.ParseVector(value.Score); err == nil {
			return c.BaseScore(), 31
		}
	case "CVSS_V4":
		if _, err := cvss4.ParseVector(value.Score); err != nil {
			break
		}
		// Score() includes optional threat/environment metrics. Keep only base metrics.
		base := []string{"CVSS:4.0"}
		for _, metric := range strings.Split(value.Score, "/")[1:] {
			key, _, _ := strings.Cut(metric, ":")
			switch key {
			case "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA":
				base = append(base, metric)
			}
		}
		if c, err := cvss4.ParseVector(strings.Join(base, "/")); err == nil {
			return c.Score(), 40
		}
	}
	return -1, 0
}
