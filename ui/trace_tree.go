package main

import (
	"fmt"
	"time"
)

type TraceNode struct {
	Span         Object
	Children     []*TraceNode
	Expanded     bool
	Note, Timing string
	Inspect      func()
}

func traceTree(spans []Object, inspect func(Object)) []*TraceNode {
	nodes := map[string]*TraceNode{}
	ordered := []*TraceNode{}
	var origin time.Time
	for _, span := range spans {
		id := span.Text("span_id")
		if id == "" || nodes[id] != nil {
			continue
		}
		start, _ := time.Parse(time.RFC3339Nano, span.Text("started_at"))
		end, _ := time.Parse(time.RFC3339Nano, span.Text("ended_at"))
		if origin.IsZero() {
			origin = start
		}
		node := &TraceNode{Span: span, Timing: fmt.Sprintf("+%.1f ms · %.1f ms", float64(start.Sub(origin))/float64(time.Millisecond), float64(end.Sub(start))/float64(time.Millisecond)), Inspect: func() { inspect(span) }}
		nodes[id] = node
		ordered = append(ordered, node)
	}
	roots := []*TraceNode{}
	for _, node := range ordered {
		parentID := node.Span.Text("parent_span_id")
		parent := nodes[parentID]
		seen := map[string]bool{node.Span.Text("span_id"): true}
		for ancestor := parent; ancestor != nil; ancestor = nodes[ancestor.Span.Text("parent_span_id")] {
			id := ancestor.Span.Text("span_id")
			if seen[id] {
				parent = nil
				node.Note = "Invalid parent cycle"
				break
			}
			seen[id] = true
		}
		if parent == nil {
			if parentID != "" && node.Note == "" {
				node.Note = "Parent span not retained"
			}
			node.Expanded = true
			roots = append(roots, node)
		} else {
			parent.Children = append(parent.Children, node)
		}
	}
	return roots
}
