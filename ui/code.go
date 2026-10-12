package main

import (
	"fmt"
	"sort"
	"strings"
)

func (c *Root) openCodeAnalysis(key string) {
	c.SourceFolders = nil
	c.CodeScan, c.CodeFile, c.CodeQuery, c.CodeCategory = key, "", "", ""
	c.CodeOffset, c.CodeIssueOffset = 0, 0
	c.Modal = &ModalData{Label: "Code analysis", Analysis: true}
	c.Rebuild()
}

func (c *Root) returnCodeAnalysis() {
	c.Modal = &ModalData{Label: "Code analysis", Analysis: true}
	c.Rebuild()
}

func (c *Root) codeAnalysis() {
	c.Title = "Inspect code from agents and containers."
	c.Description = "Source files, security issues, bugs and maintainability findings reported by source scan workers."
	projects := panel("Analyzed folders", "Select a folder to explore its source files and issues.", "Folder / appliance", "Source files", "Last analysis", "Results")
	var selected Object
	for _, scan := range c.Data.List("scans") {
		if scan.Text("artifact_type") != "repository" {
			continue
		}
		key := scan.Text("appliance_id") + "\x00" + scan.Text("artifact")
		if key == c.CodeScan {
			selected = scan
		}
		count := "Rescan required"
		if scan["code"] != nil {
			count = fmt.Sprint(len(scan.Obj("code").List("files")))
		}
		projects.Rows = append(projects.Rows, []Cell{deviceCell(scan, scan.Text("artifact"), scan.Text("appliance_id")), text(count), text(stamp(scan.Text("scanned_at"))), inspect("View analysis", func() {
			c.OpenCodeAnalysis(key)
		})})
	}
	c.Panels = append(c.Panels, projects)
	if len(projects.Rows) == 0 {
		projects.Empty, projects.Hint = "No folders analyzed", "Configure source scans on an agent or container worker to send reports here."
	}
	if c.Modal == nil || !c.Modal.Analysis {
		return
	}
	m := c.Modal
	m.Panels, m.Stats, m.SourceTree = nil, nil, nil
	if selected == nil {
		m.Title, m.Description = "Scan unavailable", "This scan is no longer in the current results."
		return
	}
	m.Title, m.Description = selected.Text("artifact"), "Source files, findings and analyzer coverage from this scan."
	m.Fields = [][2]string{{"Appliance", selected.Text("appliance_id")}, {"Last analysis", stamp(selected.Text("scanned_at"))}, {"Coverage", selected.Text("coverage")}, {"Scanner", selected.Text("scanner_version")}}
	if selected["code"] == nil {
		p := panel("Source analysis not recorded", "This older report contains dependency or audit findings. Analyze the folder again to inspect its source files.")
		m.Panels = append(m.Panels, p)
		return
	}
	code := selected.Obj("code")
	var sourceIssues, dependencyIssues []Object
	counts := map[string]int{}
	fileCounts := map[string]int{}
	for _, f := range c.Data.List("findings") {
		if f.Text("artifact") != selected.Text("artifact") || f.Text("appliance_id") != selected.Text("appliance_id") {
			continue
		}
		if f.Text("installed") != "working-tree" {
			dependencyIssues = append(dependencyIssues, f)
			continue
		}
		sourceIssues = append(sourceIssues, f)
		counts[fallback(f.Text("category"), "security")]++
		path := f.Text("target")
		if i := strings.LastIndex(path, ":"); i >= 0 {
			path = path[:i]
		}
		fileCounts[path]++
	}
	files, linesTotal := code.List("files"), 0
	languages := map[string]bool{}
	for _, f := range files {
		linesTotal += int(f.Number("lines"))
		languages[f.Text("language")] = true
	}
	var names []string
	for name := range languages {
		names = append(names, name)
	}
	sort.Strings(names)
	m.Stats = [][3]string{{"Source files", fmt.Sprint(len(files)), strings.Join(names, ", ")}, {"Lines", fmt.Sprint(linesTotal), "Physical source lines"}, {"Security", fmt.Sprint(counts["security"]), "Review required"}, {"Reliability", fmt.Sprint(counts["reliability"]), "Potential bugs"}, {"Maintainability", fmt.Sprint(counts["maintainability"]), "Code-quality issues"}}
	coverage := panel("Analysis coverage", selected.Text("artifact"), "Analyzer", "Status", "Details")
	for _, a := range code.List("analyzers") {
		coverage.Rows = append(coverage.Rows, []Cell{text(a.Text("name")), badge(strings.ToUpper(a.Text("status"))), text(a.Text("warning"))})
	}
	for _, w := range list(selected["warnings"]) {
		coverage.Lines = append(coverage.Lines, fmt.Sprint(w))
	}
	if len(files) == 0 {
		coverage.Empty, coverage.Hint = "No supported source files found", "Choose a folder containing Go, Python, JavaScript, TypeScript or Ruby code."
	}
	m.Panels = append(m.Panels, coverage)
	query := strings.ToLower(c.CodeQuery)
	var filtered []Object
	for _, f := range files {
		if strings.Contains(strings.ToLower(f.Text("path")), query) {
			filtered = append(filtered, f)
		}
	}
	m.SourceTree = sourceTree(filtered, fileCounts)
	issues := panel("Code issues", fallback(c.CodeFile, "All files in the selected folder"), "File / line", "Category", "Severity", "Rule / issue", "Review")
	var matches []Object
	for _, f := range sourceIssues {
		if c.CodeFile != "" && !strings.HasPrefix(f.Text("target"), c.CodeFile+":") {
			continue
		}
		if c.CodeCategory != "" && fallback(f.Text("category"), "security") != c.CodeCategory {
			continue
		}
		if !strings.Contains(strings.ToLower(f.Text("target")+" "+f.Text("advisory")+" "+f.Text("title")), query) {
			continue
		}
		matches = append(matches, f)
	}
	for _, f := range matches[min(c.CodeIssueOffset, len(matches)):min(c.CodeIssueOffset+25, len(matches))] {
		issues.Rows = append(issues.Rows, []Cell{text(f.Text("target")), text(fallback(f.Text("category"), "security")), badge(f.Text("severity")), lines(f.Text("advisory"), f.Text("title")), inspect("Review issue", func() { c.ShowFinding(f) })})
	}
	if len(matches) == 0 {
		issues.Empty, issues.Hint = "No matching code issues", "Check analysis coverage above; unavailable analyzers do not establish clean code."
	}
	issues.Total, issues.Offset, issues.Limit = len(matches), c.CodeIssueOffset, 25
	issues.Previous = func() { c.CodeIssueOffset = max(0, c.CodeIssueOffset-25); c.Rebuild() }
	issues.Next = func() { c.CodeIssueOffset += 25; c.Rebuild() }
	if c.CodeFile != "" {
		m.Title, m.Description = c.CodeFile, "File issues · "+selected.Text("artifact")
		m.Stats = nil
		m.Panels = nil
	}
	m.Panels = append(m.Panels, issues)
	if c.CodeFile == "" && len(dependencyIssues) > 0 {
		m.Panels = append(m.Panels, c.findingsPanel("Dependency vulnerabilities", dependencyIssues))
	}
}
