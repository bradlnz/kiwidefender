package main

import (
	"sort"
	"strings"
)

type FileNode struct {
	Name, Path string
	File       Object
	Issues     int
	Children   []*FileNode
}

func sourceTree(files []Object, issues map[string]int) *FileNode {
	root := &FileNode{}
	directories := map[string]*FileNode{"": root}
	for _, file := range files {
		path := file.Text("path")
		parts := strings.Split(strings.ReplaceAll(path, "\\", "/"), "/")
		// Bound display nesting for externally supplied scanner paths; the file path stays intact.
		if len(parts) > 32 {
			parts = append(parts[:31], strings.Join(parts[31:], "/"))
		}
		parent, prefix := root, ""
		for _, name := range parts[:len(parts)-1] {
			if name == "" {
				continue
			}
			prefix += name + "/"
			if directories[prefix] == nil {
				node := &FileNode{Name: name, Path: prefix}
				directories[prefix] = node
				parent.Children = append(parent.Children, node)
			}
			parent = directories[prefix]
		}
		parent.Children = append(parent.Children, &FileNode{Name: parts[len(parts)-1], Path: path, File: file, Issues: issues[path]})
	}
	for _, directory := range directories {
		sort.SliceStable(directory.Children, func(i, j int) bool {
			a, b := directory.Children[i], directory.Children[j]
			if (a.File == nil) != (b.File == nil) {
				return a.File == nil
			}
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		})
	}
	return root
}

func (c *Root) SourceFolderOpen(path string) bool {
	if value, ok := c.SourceFolders[path]; ok {
		return value
	}
	return c.CodeQuery != "" || strings.HasPrefix(strings.ReplaceAll(c.CodeFile, "\\", "/"), path)
}
func (c *Root) SetSourceFolder(path string, open bool) {
	if c.SourceFolders == nil {
		c.SourceFolders = map[string]bool{}
	}
	c.SourceFolders[path] = open
}
func (c *Root) SelectSourceFile(path string) { c.CodeFile = path; c.CodeIssueOffset = 0; c.Rebuild() }
