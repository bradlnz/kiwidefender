package main

import "testing"

func TestDeviceIconsUseReportedType(t *testing.T) {
	for _, tc := range []struct {
		device Object
		want   string
	}{
		{Object{"artifact_type": "kubernetes_resource"}, "kubernetes"},
		{Object{"artifact_type": "container_image"}, "containers"},
		{Object{"artifact_type": "linux_host"}, "linux"},
		{Object{"tags": Object{"os": "Windows"}}, "windows"},
		{Object{"tags": Object{"platform": "darwin"}}, "macos"},
		{Object{"id": "windows-laptop", "tags": Object{"os": "unknown"}}, "device"},
	} {
		if got := deviceIcon(tc.device); got != tc.want {
			t.Fatalf("%v: %s, want %s", tc.device, got, tc.want)
		}
	}
}
