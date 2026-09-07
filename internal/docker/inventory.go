package docker

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

// Inventory returns only package databases. No archive is extracted and no
// symlink, executable, package script or path traversal is followed.
func (c *Client) Inventory(ctx context.Context, id string) (map[string][]byte, error) {
	if !validContainerID(id) {
		return nil, errors.New("invalid container ID")
	}
	prefix, err := c.prefix()
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	total := int64(0)
	for _, target := range []string{"/etc/os-release", "/usr/lib/os-release", "/var/lib/dpkg/status", "/lib/apk/db/installed", "/var/lib/pacman/local", "/var/lib/rpm", "/usr/lib/sysimage/rpm", "/var/db/xbps", "/var/db/pkg", "/var/log/packages", "/var/lib/pkgtools/packages", "/usr/lib/opkg/status", "/var/lib/opkg/status"} {
		err := func() error {
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+prefix+"/containers/"+id+"/archive?"+url.Values{"path": {target}}.Encode(), nil)
			res, err := c.http.Do(req)
			if err != nil {
				return err
			}
			defer res.Body.Close()
			if res.StatusCode == 404 {
				return nil
			}
			if res.StatusCode != 200 {
				return errors.New("container package archive unavailable")
			}
			reader := tar.NewReader(io.LimitReader(res.Body, 40<<20))
			for {
				h, err := reader.Next()
				if err == io.EOF {
					return nil
				}
				if err != nil {
					return err
				}
				if !h.FileInfo().Mode().IsRegular() {
					continue
				}
				name := path.Clean(h.Name)
				base := path.Base(target)
				if name != base && !strings.HasPrefix(name, base+"/") {
					return errors.New("invalid inventory archive path")
				}
				relative := strings.TrimPrefix(strings.TrimPrefix(name, base), "/")
				dest := target
				if relative != "" {
					dest = path.Join(target, relative)
				}
				leaf := path.Base(dest)
				allowed := dest == target || strings.Contains(target, "/rpm") || target == "/var/db/xbps" && strings.HasPrefix(leaf, "pkgdb-") || target == "/var/lib/pacman/local" && leaf == "desc" || target == "/var/db/pkg" && (leaf == "PF" || leaf == "+CONTENTS") || target == "/var/log/packages" || target == "/var/lib/pkgtools/packages"
				if !allowed {
					continue
				}
				if h.Size < 0 || h.Size > 32<<20 || total+h.Size > 32<<20 || len(out) >= 10000 {
					return errors.New("container inventory exceeds limits")
				}
				b, err := io.ReadAll(reader)
				if err != nil {
					return err
				}
				out[dest] = b
				total += int64(len(b))
			}
		}()
		if err != nil {
			return nil, err
		}
	}
	if _, ok := out["/etc/os-release"]; !ok {
		out["/etc/os-release"] = out["/usr/lib/os-release"]
	}
	return out, nil
}
