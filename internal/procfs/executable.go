package procfs

import (
	"crypto/sha256"
	"debug/buildinfo"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/bradlnz/kiwidefender/internal/model"
)

func (r *Reader) executable(dir string) *model.Executable {
	path := filepath.Join(dir, "exe")
	name, err := os.Readlink(path)
	if err != nil {
		return &model.Executable{Coverage: "unavailable"}
	}
	out := model.Executable{Path: name, Coverage: "unavailable"}
	if len(name) > 4096 {
		out.Path = ""
		return &out
	}
	f, err := os.Open(path)
	if err != nil {
		return &out
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return &out
	}
	st := info.Sys().(*syscall.Stat_t)
	key := fmt.Sprintf("%d:%d:%d:%d:%d:%d:%d", st.Dev, st.Ino, st.Size, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec)
	r.codeMu.Lock()
	cached, ok := r.codeCache[key]
	r.codeMu.Unlock()
	if ok {
		cached.Path = name
		return &cached
	}
	// ponytail: hash at most 128 MiB per distinct executable and retain 256
	// identities. Larger binaries retain path-only coverage; tune from measurements.
	if info.Size() > 128<<20 {
		out.Coverage = "size_limit"
		return &out
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, (128<<20)+1))
	if err != nil || n != info.Size() {
		return &out
	}
	out.SHA256 = fmt.Sprintf("%x", hash.Sum(nil))
	out.Coverage = "binary_only"
	if build, err := buildinfo.Read(f); err == nil {
		out.GoVersion = build.GoVersion
		out.Module = build.Main.Path
		out.Version = build.Main.Version
		for _, setting := range build.Settings {
			switch setting.Key {
			case "vcs.revision":
				out.Revision = setting.Value
			case "vcs.modified":
				out.Modified = setting.Value == "true"
			}
		}
		out.Coverage = "go_build_metadata"
	}
	for _, v := range []string{out.GoVersion, out.Module, out.Version, out.Revision} {
		if len(v) > 512 {
			return &model.Executable{Path: name, Coverage: "unavailable"}
		}
	}
	after, err := f.Stat()
	current, linkErr := os.Readlink(path)
	if err != nil || linkErr != nil || current != name {
		return &model.Executable{Path: name, Coverage: "changed_during_read"}
	}
	next := after.Sys().(*syscall.Stat_t)
	if next.Size != st.Size || next.Mtim != st.Mtim || next.Ctim != st.Ctim {
		return &model.Executable{Path: name, Coverage: "changed_during_read"}
	}
	r.codeMu.Lock()
	if r.codeCache == nil || len(r.codeCache) >= 256 {
		r.codeCache = map[string]model.Executable{}
	}
	r.codeCache[key] = out
	r.codeMu.Unlock()
	return &out
}
