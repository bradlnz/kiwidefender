package scanner

import (
	"context"
	"errors"
	"net/http"
)

// RepositoryReport combines local analysis and dependency advisories for CLI and appliance scans.
func RepositoryReport(ctx context.Context, client *http.Client, path, version string) (Report, error) {
	packages, audits, warnings, code, err := Repository(ctx, path)
	if err != nil {
		return Report{}, err
	}
	report := Assess(ctx, client, path, "repository", "", version, packages, warnings)
	report.Findings = append(report.Findings, audits...)
	report.Code = code
	if len(report.Findings) > 5000 {
		return Report{}, errors.New("repository findings exceed ingestion limit")
	}
	return report, nil
}
