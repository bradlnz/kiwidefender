package main

import "strings"

var iconPaths = map[string]string{
	"folder":        "M3 6h7l2 3h9v11H3z M3 6V4h7l2 2",
	"file":          "M5 3h9l5 5v13H5z M14 3v6h5 M8 13h8 M8 17h6",
	"observability": "M3 3v18h18 M6 15l4-6 4 4 6-9",
	"graph":         "M9 3h6v6H9z M2 16h6v6H2z M16 16h6v6h-6z M12 9v4 M5 16v-3h14v3",
	"overview":      "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
	"findings":      "M12 3 2 21h20L12 3z M12 9v5 M12 17v.1",
	"device":        "M4 3h16v7H4z M4 14h16v7H4z M7 6.5h.1 M7 17.5h.1 M16 6.5h1 M16 17.5h1",
	"security":      "M12 3 3 7v5c0 5 9 9 9 9s9-4 9-9V7l-9-4z M8 12l3 3 5-6",
	"code":          "m8 6-6 6 6 6 M16 6l6 6-6 6 M14 3l-4 18",
	"kubernetes":    "M12 2 3 7v10l9 5 9-5V7l-9-5z M3 7l9 5 9-5 M12 12v10 M12 2v5 M3 17l5-3 M21 17l-5-3",
	"patches":       "M12 3v12 M7 10l5 5 5-5 M4 16v5h16v-5",
	"processes":     "M8 8h8v8H8z M9 2v3 M15 2v3 M9 19v3 M15 19v3 M2 9h3 M2 15h3 M19 9h3 M19 15h3 M5 5h14v14H5z",
	"containers":    "m12 3 9 5v9l-9 5-9-5V8l9-5z M3 8l9 5 9-5 M12 13v9 M7 5.8l9 5",
	"calls":         "M3 12h4l3-8 4 16 3-8h4",
	"integrations":  "m8 8 8 8 M15 4l5 5 M17 2l-4 4 5 5 4-4 M2 17l4-4 5 5-4 4 M9 15l6-6",
	"users":         "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2 M13 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0 M17 3a4 4 0 0 1 0 8 M18 15a4 4 0 0 1 4 4v2",
	"audit":         "M5 3h14v18H5z M8 7h8 M8 12h8 M8 17h5",
	"linux":         "M4 4h16v16H4z m4 4 4 4-4 4 M14 16h3",
	"windows":       "M3 3h8v8H3z M14 3h7v8h-7z M3 14h8v7H3z M14 14h7v7h-7z",
	"macos":         "M4 3h16v13H4z M2 20h20 M8 16l-1 4 M16 16l1 4",
}

func iconPath(name string) string {
	if path := iconPaths[name]; path != "" {
		return path
	}
	return iconPaths["device"]
}

func deviceIcon(o Object) string {
	switch o.Text("artifact_type") {
	case "kubernetes_resource":
		return "kubernetes"
	case "container_image":
		return "containers"
	case "linux_host":
		return "linux"
	case "repository", "go_module", "python_project", "node_project":
		return "code"
	}
	for _, key := range []string{"os", "platform"} {
		switch strings.ToLower(o.Obj("tags").Text(key)) {
		case "linux", "debian", "ubuntu", "alpine", "arch", "rhel", "fedora":
			return "linux"
		case "windows":
			return "windows"
		case "macos", "darwin":
			return "macos"
		}
	}
	return "device"
}

func deviceCell(o Object, name, sub string) Cell {
	cell := lines(name, sub)
	cell.Icon = deviceIcon(o)
	return cell
}
