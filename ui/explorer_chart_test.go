package main

import (
	"strings"
	"testing"
)

func TestExplorerPathsAndChartGaps(t *testing.T) {
	tree := sourceTree([]Object{{"path": "z.go"}, {"path": "src/main.go"}, {"path": "src/nested/helper.go"}, {"path": `win\agent.cs`}}, map[string]int{"src/main.go": 2})
	if len(tree.Children) != 3 || tree.Children[0].Name != "src" || tree.Children[1].Name != "win" || tree.Children[2].Name != "z.go" {
		t.Fatal("directories must sort before files")
	}
	src := tree.Children[0]
	if src.Children[0].Name != "nested" || src.Children[1].Path != "src/main.go" || src.Children[1].Issues != 2 || tree.Children[1].Children[0].Path != `win\agent.cs` {
		t.Fatal("path or issue count lost")
	}
	root := Root{CodeFile: "src/nested/helper.go"}
	if !root.SourceFolderOpen("src/") || !root.SourceFolderOpen("src/nested/") || root.SourceFolderOpen("win/") {
		t.Fatal("selected path expansion")
	}
	root.SetSourceFolder("src/", false)
	if root.SourceFolderOpen("src/") {
		t.Fatal("folder did not collapse")
	}
	zero, ten := 0.0, 10.0
	chart := ChartData{Labels: []string{"one", "two", "three"}, Series: []ChartSeries{{Values: []*float64{&zero, nil, &ten}}}}
	path := chart.Path(chart.Series[0])
	if strings.Count(path, "M") != 2 || strings.Contains(path, "L") || !chart.HasValues() || chart.Scale() != 10 {
		t.Fatalf("missing sample connected as zero: %s", path)
	}
}

func TestChartAreaPreservesGaps(t *testing.T) {
	zero, ten := 0.0, 10.0
	c := ChartData{Labels: []string{"one", "two", "three", "four"}, Series: []ChartSeries{{Values: []*float64{&zero, &ten, nil, &ten}}}}
	area := c.Area(c.Series[0])
	if strings.Count(area, "M") != 2 || strings.Count(area, "Z") != 2 || c.BarWidth() <= 1 {
		t.Fatal("invalid area or bar geometry", area)
	}
	c.Series[0].Values = []*float64{nil, nil, nil, nil}
	if c.Area(c.Series[0]) != "" || c.HasValues() {
		t.Fatal("missing samples became measurements")
	}
}
