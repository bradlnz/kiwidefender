#!/usr/bin/env python3
"""Generate Vugu Go components and embed a CSP-compatible WebAssembly UI."""
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "internal/portal/web"
GO = os.environ.get("GO", "go")


def run(*args, **kwargs):
    return subprocess.check_output([GO, *args], cwd=kwargs.pop("cwd", ROOT), text=True, **kwargs).strip()


def main():
    subprocess.run(["npm", "ci", "--prefix", "ui/query", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=ROOT, check=True)
    subprocess.run(["npm", "run", "--prefix", "ui/query", "build"], cwd=ROOT, check=True)
    module = json.loads(run("mod", "download", "-json", "github.com/vugu/vugu"))
    if module["Version"] != "v0.5.1":
        raise SystemExit("Review the CSP renderer patch before changing Vugu version")
    source = Path(module["Dir"])
    run("run", "github.com/vugu/vugu/cmd/vugugen", "-skip-go-mod", "-skip-main", "ui")
    # Vugu injects its fixed helper with eval. Serve that exact helper externally
    # and replace only its initialization call; JavaScript eval stays forbidden.
    renderer = source / "domrender/renderer-js.go"
    original = renderer.read_text()
    needle = 'ret.window.Call("eval", jsHelperScript)'
    if original.count(needle) != 1:
        raise SystemExit("Vugu renderer changed; review its initialization")
    replacement = 'if ret.window.Get("vuguRender").IsUndefined() { return nil, errors.New("Vugu renderer helper was not loaded") }'
    with tempfile.TemporaryDirectory(prefix="kiwidefender-ui-") as directory:
        temp = Path(directory)
        patched = temp / "vugu"
        shutil.copytree(source, patched, copy_function=shutil.copyfile)
        (patched / "domrender/renderer-js.go").write_text(original.replace(needle, replacement))
        modfile = temp / "go.mod"
        shutil.copyfile(ROOT / "go.mod", modfile)
        shutil.copyfile(ROOT / "go.sum", temp / "go.sum")
        # A relative replacement and isolated source copy keep temporary paths
        # out of Go build metadata, preserving reproducible release assets.
        shutil.copytree(ROOT / "ui", temp / "ui")
        run("mod", "edit", "-replace=github.com/vugu/vugu=./vugu", cwd=temp)
        env = dict(os.environ, GOOS="js", GOARCH="wasm", CGO_ENABLED="0")
        wasm = temp / "portal.wasm"
        run("build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w -buildid=", "-o", str(wasm), "./ui", env=env, cwd=temp)
        (WEB / "portal.wasm").write_bytes(wasm.read_bytes())
        (WEB / "portal.wasm.gz").write_bytes(gzip.compress(wasm.read_bytes(), mtime=0))
    goroot = Path(run("env", "GOROOT"))
    shutil.copyfile(goroot / "lib/wasm/wasm_exec.js", WEB / "wasm_exec.js")
    helper = (source / "domrender/renderer-js-script.go").read_text()
    literal = re.search(r'const jsHelperScript = (".*")', helper)
    if literal is None:
        raise SystemExit("Vugu helper changed; review its static extraction")
    (WEB / "vugu-renderer.js").write_text(json.loads(literal[1]) + "\n")
    print(f"Vugu {module['Version']}: {(WEB / 'portal.wasm.gz').stat().st_size:,} compressed bytes")


if __name__ == "__main__":
    main()
