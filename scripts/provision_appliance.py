#!/usr/bin/env python3
"""Provision or rotate an appliance token without printing its value."""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        raise ValueError(f"private owned directory required: {path}")


def read_private(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
        ):
            raise ValueError(f"unsafe credential file: {path}")
        content = handle.read(65537)
        if len(content) > 65536:
            raise ValueError("credential file exceeds 64 KiB")
        return content


def atomic(path, content):
    if path.exists() or path.is_symlink():
        read_private(path)
    descriptor, pending = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(pending, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(pending):
            os.unlink(pending)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--id", required=True)
    parser.add_argument("--tokens-file", type=Path, required=True)
    parser.add_argument("--output-token", type=Path, required=True)
    parser.add_argument("--rotate", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", args.id):
        parser.error("invalid appliance ID")
    if args.tokens_file.resolve() == args.output_token.resolve():
        parser.error("token map and appliance output must be separate files")
    for parent in {args.tokens_file.parent, args.output_token.parent}:
        private_directory(parent)
    import fcntl

    lock_path = args.tokens_file.parent / ".provision.lock"
    lock = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(lock)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
        ):
            raise ValueError("unsafe provisioning lock")
        fcntl.flock(lock, fcntl.LOCK_EX)
        tokens = (
            json.loads(read_private(args.tokens_file))
            if args.tokens_file.exists()
            else {}
        )
        if not isinstance(tokens, dict) or any(
            not isinstance(v, str) for v in tokens.values()
        ):
            parser.error("invalid token map")
        if (args.id in tokens or args.output_token.exists()) and not args.rotate:
            parser.error("credential exists; use --rotate explicitly")
        if args.id not in tokens and len(tokens) >= 1024:
            parser.error("token map is full")
        token = secrets.token_hex(32)
        tokens[args.id] = token
        encoded = (json.dumps(tokens, indent=2) + "\n").encode()
        if len(encoded) > 65536:
            parser.error("token map exceeds 64 KiB")
        atomic(args.output_token, (token + "\n").encode())
        atomic(args.tokens_file, encoded)
    finally:
        os.close(lock)
    print(
        f"Provisioned {args.id}. Deploy {args.output_token} privately; reload the central service with SIGHUP."
    )


if __name__ == "__main__":
    main()
