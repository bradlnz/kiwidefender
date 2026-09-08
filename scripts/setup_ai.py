#!/usr/bin/env python3
"""Install bundled instruction-only skills; preview by default, never overwrite."""
import argparse
from pathlib import Path
import shutil


def install(client, base, apply=False):
    source = Path(__file__).resolve().parents[1] / "integrations/kiwidefender/skills"
    clients = ("codex", "claude") if client == "both" else (client,)
    changes = []
    for name in clients:
        folder = ".agents" if name == "codex" else ".claude"
        for skill in sorted(source.iterdir()):
            if not (skill / "SKILL.md").is_file():
                continue
            dest = base / folder / "skills" / skill.name
            if dest.exists() or dest.is_symlink():
                if dest.is_dir() and not dest.is_symlink() and (dest / "SKILL.md").read_bytes() == (skill / "SKILL.md").read_bytes():
                    continue
                raise ValueError(f"Existing skill differs; refusing to overwrite: {dest}")
            changes.append((skill, dest))
    for skill, dest in changes:
        print(f"{'Install' if apply else 'Would install'} {dest}")
        if apply:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(skill, dest)
    return len(changes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", choices=("codex", "claude", "both"), default="both")
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--user", action="store_true", help="install for the current user")
    scope.add_argument("--project", type=Path, help="install in this project's agent skill directories")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    count = install(args.client, Path.home() if args.user else args.project.resolve(), args.apply)
    print(f"{count} skill installations {'completed' if args.apply else 'previewed'}. Configure OAuth MCP separately; see docs/ai-integrations.md.")


if __name__ == "__main__":
    main()
