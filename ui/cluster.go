package main

import (
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
)

func clusterValue(scan Object, key string) string {
	value := scan.Obj("tags").Text(key)
	if value == "" && key == "cluster" {
		value = scan.Text("appliance_id")
	}
	return fallback(value, "Not reported")
}
func resourceName(scan Object) string {
	artifact := scan.Text("artifact")
	if u, err := url.Parse(artifact); err == nil && u.Scheme == "k8s" {
		return path.Base(u.Path)
	}
	return artifact
}
func (c *Root) ClusterOptions(key string) []string {
	seen := map[string]bool{}
	for _, s := range c.Data.List("scans") {
		if key != "cluster" && c.KubeCluster != "" && clusterValue(s, "cluster") != c.KubeCluster {
			continue
		}
		seen[clusterValue(s, key)] = true
	}
	var values []string
	for value := range seen {
		values = append(values, value)
	}
	sort.Strings(values)
	return values
}
func (c *Root) ResetCluster() { c.ResourcePage = 0; c.Page = 0; c.Rebuild() }
func (c *Root) cluster() {
	c.Title = "Explore your Kubernetes clusters."
	c.Description = "Browse namespaces and resources from the latest received cluster scans."
	scans, findings := c.Data.List("scans"), c.Data.List("findings")
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Text("appliance_id")+"\x00"+f.Text("artifact")]++
	}
	kinds, selected := map[string]int{}, map[string]bool{}
	var resources []Object
	packages, gaps, total := 0, 0, 0
	query := strings.ToLower(c.KubeQuery)
	for _, s := range scans {
		if c.KubeCluster != "" && clusterValue(s, "cluster") != c.KubeCluster {
			continue
		}
		if c.KubeNamespace != "" && clusterValue(s, "namespace") != c.KubeNamespace {
			continue
		}
		if !strings.Contains(strings.ToLower(s.Text("artifact")+" "+s.Text("appliance_id")), query) {
			continue
		}
		kind := clusterValue(s, "kind")
		kinds[kind]++
		total++
		if c.KubeKind != "" && kind != c.KubeKind {
			continue
		}
		resources = append(resources, s)
		packages += int(s.Number("packages"))
		if s.Text("coverage") != "complete" {
			gaps++
		}
		selected[s.Text("appliance_id")+"\x00"+s.Text("artifact")] = true
	}
	c.KubeKinds = [][2]string{{"", fmt.Sprint(total)}}
	var names []string
	for name := range kinds {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		c.KubeKinds = append(c.KubeKinds, [2]string{name, fmt.Sprint(kinds[name])})
	}
	var matched []Object
	for _, f := range findings {
		if selected[f.Text("appliance_id")+"\x00"+f.Text("artifact")] {
			matched = append(matched, f)
		}
	}
	c.Stats = [][3]string{{"Resources", fmt.Sprint(len(resources)), "Matching current filters"}, {"Findings", fmt.Sprint(len(matched)), "Scanner-reported evidence"}, {"Packages", fmt.Sprint(packages), "Across matching resources"}, {"Coverage gaps", fmt.Sprint(gaps), "Partial or unavailable scans"}}
	p := panel("Cluster resources", "Select a resource to inspect its evidence. Package inventory is loaded on demand.", "Name / appliance", "Kind", "Namespace", "Coverage", "Findings", "Last scan", "Details", "Packages")
	start := min(c.ResourcePage*25, len(resources))
	for _, s := range resources[start:min(start+25, len(resources))] {
		p.Rows = append(p.Rows, []Cell{deviceCell(s, resourceName(s), s.Text("appliance_id")), text(clusterValue(s, "kind")), text(clusterValue(s, "namespace")), badge(strings.ToUpper(s.Text("coverage"))), text(counts[s.Text("appliance_id")+"\x00"+s.Text("artifact")]), text(stamp(s.Text("scanned_at"))), inspect("Inspect resource", func() { c.ShowClusterResource(s) }), action("Load packages", func() { c.SelectPackageScan(s) })})
	}
	p.Total, p.Offset, p.Limit = len(resources), start, 25
	p.Previous = func() { c.ResourcePage--; c.Rebuild() }
	p.Next = func() { c.ResourcePage++; c.Rebuild() }
	if len(resources) == 0 {
		p.Empty = "No matching resources"
		p.Hint = "Adjust the cluster, namespace, resource type or search. Refresh to load newer scans."
	}
	c.Panels = append(c.Panels, p, c.findingsPanel("Cluster findings", matched))
	c.Notices = append(c.Notices, "This console shows received scan evidence. Resource health, logs and live manifests are not collected by the cluster scanner.")
}

func (c *Root) showClusterResource(scan Object) {
	m := &ModalData{Label: "Cluster resource", Title: resourceName(scan), Fields: [][2]string{{"Cluster", clusterValue(scan, "cluster")}, {"Namespace", clusterValue(scan, "namespace")}, {"Kind", clusterValue(scan, "kind")}, {"Appliance", scan.Text("appliance_id")}, {"Coverage", scan.Text("coverage")}, {"Packages", fmt.Sprint(scan["packages"])}, {"Last scan", stamp(scan.Text("scanned_at"))}}, Raw: pretty(scan), RawLabel: "Collected resource metadata"}
	var findings []Object
	for _, f := range c.Data.List("findings") {
		if f.Text("appliance_id") == scan.Text("appliance_id") && f.Text("artifact") == scan.Text("artifact") {
			findings = append(findings, f)
		}
	}
	p := panel("Resource findings", "Findings reported for this resource.", "Advisory", "Severity", "Package / installed", "Appliance / artifact", "Fix version", "Status", "Action")
	p.Limit, p.Total = 25, len(findings)
	fill := func() { p.Rows = c.findingRows(findings[p.Offset:min(p.Offset+25, len(findings))], false) }
	p.Previous = func() { p.Offset = max(0, p.Offset-25); fill() }
	p.Next = func() { p.Offset += 25; fill() }
	fill()
	if len(findings) == 0 {
		p.Empty = "No findings reported"
		p.Hint = "Check coverage before drawing conclusions."
	}
	for _, warning := range list(scan["warnings"]) {
		p.Lines = append(p.Lines, fmt.Sprint(warning))
	}
	m.Panels = []*PanelData{p}
	c.Modal = m
}
