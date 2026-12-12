#!/usr/bin/env python3
"""Build deterministic Linux release archives with a pinned Go toolchain.
Populate the pinned Go module cache before building offline.
Checksums/provenance here are NOT signatures or independent attestations.
"""

import datetime
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def archive(path, files, epoch):
    with path.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=epoch) as zipped:
            with tarfile.open(fileobj=zipped, mode="w") as tar:
                for name, (data, mode) in sorted(files.items()):
                    info = tarfile.TarInfo(name)
                    info.size, info.mode, info.mtime = len(data), mode, epoch
                    info.uid = info.gid = 0
                    info.uname = info.gname = "root"
                    tar.addfile(info, io.BytesIO(data))


def main():
    os.chdir(ROOT)
    expected = "go" + (ROOT / ".go-version").read_text().strip()
    actual = output("go", "env", "GOVERSION")
    if actual != expected:
        raise SystemExit(
            f"release build requires {expected}; found {actual}. Development builds use make build."
        )
    if output("git", "status", "--porcelain", "--untracked-files=normal"):
        raise SystemExit("release builds require a clean, committed source tree")
    version = (ROOT / "VERSION").read_text().strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.]+)?", version):
        raise SystemExit("invalid VERSION")
    commit = output("git", "rev-parse", "HEAD")
    tree = output("git", "rev-parse", "HEAD^{tree}")
    epoch = int(output("git", "show", "-s", "--format=%ct", "HEAD"))
    built = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    image_data = dist / "image-data"
    image_data.mkdir(exist_ok=True)
    (image_data / ".keep").write_bytes(b"")
    subprocess.run(["python3", "scripts/build_portal_ui.py"], cwd=ROOT, env=dict(os.environ, GOPROXY="off", GOFLAGS="-mod=readonly"), check=True)
    hashes = []
    for arch in ("amd64", "arm64"):
        binary = dist / ("linux_" + arch) / "kiwidefender"
        binary.parent.mkdir(exist_ok=True)
        env = dict(
            os.environ,
            GOOS="linux",
            GOARCH=arch,
            CGO_ENABLED="0",
            GOAMD64="v1",
            GOTOOLCHAIN="local",
            GOPROXY="off",
            GOFLAGS="-mod=readonly",
        )
        flags = f"-s -w -buildid= -X main.version={version} -X main.commit={commit} -X main.buildDate={built}"
        subprocess.run(
            [
                "go",
                "build",
                "-trimpath",
                "-buildvcs=false",
                "-ldflags",
                flags,
                "-o",
                str(binary),
                "./cmd/kiwidefender",
            ],
            cwd=ROOT,
            env=env,
            check=True,
        )
        data = binary.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        info = {
            "schema": 1,
            "version": version,
            "commit": commit,
            "source_tree": tree,
            "source_date_epoch": epoch,
            "go_version": actual,
            "os": "linux",
            "arch": arch,
            "binary_sha256": digest,
            "provenance": "unsigned build metadata",
            "third_party_go_modules": {"collector": ["github.com/pandatix/go-cvss", "golang.org/x/mod"], "scanner": ["github.com/pandatix/go-cvss", "golang.org/x/mod"], "portal_ui": ["github.com/vugu/vugu", "github.com/vugu/vjson", "github.com/vugu/xxhash"]},
        }
        files = {
            "LICENSE": ((ROOT / "LICENSE").read_bytes(), 0o644),
            "THIRD_PARTY_NOTICES.md": ((ROOT / "THIRD_PARTY_NOTICES.md").read_bytes(), 0o644),
            "kiwidefender": (data, 0o755),
            "VERSION": ((version + "\n").encode(), 0o644),
            "BUILDINFO.json": (
                (json.dumps(info, sort_keys=True, indent=2) + "\n").encode(),
                0o644,
            ),
            "go-buildinfo.txt": (
                (output("go", "version", "-m", str(binary)) + "\n")
                .replace(str(binary), "kiwidefender")
                .encode(),
                0o644,
            ),
        }
        portal = binary.parent / "kiwidefender-portal"
        subprocess.run(
            [
                "go",
                "build",
                "-trimpath",
                "-buildvcs=false",
                "-ldflags",
                flags,
                "-o",
                str(portal),
                "./cmd/kiwidefender-portal",
            ],
            cwd=ROOT,
            env=env,
            check=True,
        )
        files["kiwidefender-portal"] = (portal.read_bytes(), 0o755)
        files["portal-buildinfo.txt"] = (
            (
                (output("go", "version", "-m", str(portal)) + "\n").replace(
                    str(portal), "kiwidefender-portal"
                )
            ).encode(),
            0o644,
        )
        files["docs/portal.md"] = ((ROOT / "docs/portal.md").read_bytes(), 0o644)
        files["deploy/kiwidefender-portal.service"] = (
            (ROOT / "deploy/kiwidefender-portal.service").read_bytes(),
            0o644,
        )
        scanner = binary.parent / "kiwidefender-scan"
        subprocess.run(
            [
                "go",
                "build",
                "-trimpath",
                "-buildvcs=false",
                "-ldflags",
                flags,
                "-o",
                str(scanner),
                "./cmd/kiwidefender-scan",
            ],
            cwd=ROOT,
            env=env,
            check=True,
        )
        files["kiwidefender-scan"] = (scanner.read_bytes(), 0o755)
        files["scanner-buildinfo.txt"] = (
            (
                (output("go", "version", "-m", str(scanner)) + "\n").replace(
                    str(scanner), "kiwidefender-scan"
                )
            ).encode(),
            0o644,
        )
        for path in (
            "deploy/kiwidefender-appliance.service",
            "deploy/kiwidefender.user.service",
            "deploy/kiwidefender-appliance.user.service",
            "deploy/kiwidefender-index.conf",
            "deploy/appliance.environment.example",
            "docs/fleet.md",
            "docs/mcp.md",
            "docs/ai-integrations.md",
            "scripts/setup_ai.py",
            "docs/code-scanning.md",
            "docs/setup.md",
            "docs/auth-and-couchdb.md",
            "docs/agent-telemetry.md",
            "docs/appliance-scanner-plan.md",
            "scripts/provision_appliance.py",
            "scripts/setup_couchdb.py",
            "scripts/setup_codex_telemetry.py",
            "deploy/compose.dev.yaml",
            "deploy/kubernetes.yaml",
            "deploy/kubernetes.Dockerfile",
            "deploy/kubernetes.Dockerfile.dockerignore",
            "deploy/kubernetes-entrypoint.sh",
            "docs/kubernetes.md",
            "docs/portal-ui.md",
            "deploy/couchdb.ini",
            "CONTRIBUTING.md",
        ):
            files[path] = ((ROOT / path).read_bytes(), 0o644)
        for plugin_file in sorted((ROOT / "integrations/kiwidefender").rglob("*")):
            if plugin_file.is_file():
                files[str(plugin_file.relative_to(ROOT))] = (plugin_file.read_bytes(), 0o644)
        files["scripts/install_appliance.sh"] = (
            (ROOT / "scripts/install_appliance.sh").read_bytes(),
            0o755,
        )
        files["assets/kiwidefender-logo.webp"] = (
            (ROOT / "assets/kiwidefender-logo.webp").read_bytes(),
            0o644,
        )
        files["GO-LICENSE.txt"] = (
            (Path(output("go", "env", "GOROOT")) / "LICENSE").read_bytes(),
            0o644,
        )
        for path in (
            "README.md",
            "SECURITY.md",
            "docs/deployment.md",
            "docs/production.md",
            "deploy/kiwidefender.service",
        ):
            files[path] = ((ROOT / path).read_bytes(), 0o644)
        # Dependency inventory for the collector, portal and scanner binaries.
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "kiwidefender",
                    "version": version,
                }
            },
            "components": [
                {"type": "library", "name": "github.com/vugu/vugu", "version": "v0.5.1", "purl": "pkg:golang/github.com/vugu/vugu@v0.5.1"},
                {"type": "library", "name": "github.com/vugu/vjson", "version": "v0.0.0-20200505061711-f9cbed27d3d9", "purl": "pkg:golang/github.com/vugu/vjson@v0.0.0-20200505061711-f9cbed27d3d9"},
                {"type": "library", "name": "github.com/vugu/xxhash", "version": "v0.0.0-20191111030615-ed24d0179019", "purl": "pkg:golang/github.com/vugu/xxhash@v0.0.0-20191111030615-ed24d0179019"},
                {"type":"library", "name":"github.com/pandatix/go-cvss", "version":"v0.6.4", "purl":"pkg:golang/github.com/pandatix/go-cvss@v0.6.4"},
                {"type":"library", "name":"golang.org/x/mod", "version":"v0.41.0", "purl":"pkg:golang/golang.org/x/mod@v0.41.0"},
                {
                    "type": "library",
                    "name": "Go runtime and standard library",
                    "version": actual,
                }
            ],
            "properties": [
                {
                    "name": "kiwidefender:scope",
                    "value": "collector, portal, scanner and Go runtime; excludes build-host OS and tool dependencies",
                }
            ],
        }
        files["sbom.cdx.json"] = (
            (json.dumps(sbom, sort_keys=True, indent=2) + "\n").encode(),
            0o644,
        )
        checksums = "".join(
            f"{hashlib.sha256(value[0]).hexdigest()}  {name}\n"
            for name, value in sorted(files.items())
        )
        files["SHA256SUMS"] = (checksums.encode(), 0o644)
        path = dist / f"kiwidefender_{version}_linux_{arch}.tar.gz"
        archive(path, files, epoch)
        hashes.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
        print(path.name, digest)
    (dist / "SHA256SUMS").write_text("".join(hashes))


if __name__ == "__main__":
    main()
