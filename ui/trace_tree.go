package main

import (
	"fmt"
	"sort"
	"time"
)

type TraceNode struct {
	Span                  Object
	Children              []*TraceNode
	Expanded              bool
	Note, Timing          string
	Layer, Service, Query string
	Offset, Width         float64
	Indent                int
	Exceptions            int
	Inspect               func()
}

func traceTree(spans []Object, inspect func(Object)) []*TraceNode {
	nodes := map[string]*TraceNode{}
	ordered := []*TraceNode{}
	spans = append([]Object(nil), spans...)
	sort.SliceStable(spans, func(i, j int) bool {
		a, _ := time.Parse(time.RFC3339Nano, spans[i].Text("started_at"))
		b, _ := time.Parse(time.RFC3339Nano, spans[j].Text("started_at"))
		return a.Before(b)
	})
	var origin, finish time.Time
	for _, span := range spans {
		start, _ := time.Parse(time.RFC3339Nano, span.Text("started_at"))
		end, _ := time.Parse(time.RFC3339Nano, span.Text("ended_at"))
		if origin.IsZero() || start.Before(origin) {
			origin = start
		}
		if end.After(finish) {
			finish = end
		}
	}
	total := float64(finish.Sub(origin))
	for _, span := range spans {
		id := span.Text("span_id")
		if id == "" || nodes[id] != nil {
			continue
		}
		if span.Text("name") == "" {
			span["name"] = span.Text("operation")
		}
		start, _ := time.Parse(time.RFC3339Nano, span.Text("started_at"))
		end, _ := time.Parse(time.RFC3339Nano, span.Text("ended_at"))

		node := &TraceNode{Span: span, Expanded: true, Timing: fmt.Sprintf("+%.1f ms · %.1f ms", float64(start.Sub(origin))/float64(time.Millisecond), float64(end.Sub(start))/float64(time.Millisecond)), Inspect: func() { inspect(span) }}
		attrs := span.Obj("otel_attributes")
		node.Service = span.Text("service")
		node.Query = attrs.Text("db.query.text")
		node.Layer = "Function"
		switch {
		case attrs.Text("kiwidefender.layer") == "frontend":
			node.Layer = "Frontend"
		case node.Query != "" || attrs.Text("db.system") != "" || attrs.Text("db.system.name") != "":
			node.Layer = "Database"
		case span.Text("span_kind") == "server":
			node.Layer = "Backend"
		case span.Text("span_kind") == "client":
			node.Layer = "HTTP / client"
		}
		node.Exceptions = int(span.Number("exception_count"))
		if total > 0 {
			node.Offset = max(0, 1000*float64(start.Sub(origin))/total)
			node.Width = max(2, 1000*float64(end.Sub(start))/total)
		}
		nodes[id] = node
		ordered = append(ordered, node)
	}
	roots := []*TraceNode{}
	for _, node := range ordered {
		parentID := node.Span.Text("parent_span_id")
		parent := nodes[parentID]
		depth := 0
		seen := map[string]bool{node.Span.Text("span_id"): true}
		for ancestor := parent; ancestor != nil; ancestor = nodes[ancestor.Span.Text("parent_span_id")] {
			id := ancestor.Span.Text("span_id")
			if seen[id] {
				parent = nil
				node.Note = "Invalid parent cycle"
				break
			}
			seen[id] = true
			depth++
		}
		if parent == nil {
			if parentID != "" && node.Note == "" {
				node.Note = "Parent span not retained"
			}
			node.Expanded = true
			roots = append(roots, node)
		} else {
			node.Indent = min(depth, 6) * 12
			parent.Children = append(parent.Children, node)
		}
	}
	return roots
}
