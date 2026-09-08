#!/usr/bin/env python3
"""Connect Codex OTLP JSON logs to the authenticated local collector."""
import argparse
import json
import os
from pathlib import Path
import stat
import tomllib

from provision_appliance import atomic, read_private


def configure(config, token):
    if not 32 <= len(token) <= 256 or any(not 33 <= ord(c) <= 126 for c in token):
        raise ValueError("invalid collector token")
    if config.is_symlink() or not config.is_file():
        raise ValueError("config must be an existing regular file")
    previous = config.read_bytes()
    metadata = config.stat()
    if metadata.st_uid != os.geteuid() or metadata.st_nlink != 1:
        raise ValueError("run setup as the config owner using a private token copy")
    parsed = tomllib.loads(previous.decode())
    desired = {"log_user_prompt": False, "tool_result": {"max_bytes": 0}, "exporter": {"otlp-http": {"endpoint": "http://127.0.0.1:4319/v1/logs", "protocol": "json", "headers": {"Authorization": "Bearer " + token}}}}
    if "otel" in parsed:
        if parsed["otel"] == desired:
            return
        raise ValueError("existing otel settings require an explicit merge; left unchanged")
    suffix = '\n# KiwiDefender local call metadata\n[otel]\nlog_user_prompt = false\ntool_result = { max_bytes = 0 }\nexporter = ' + '{ otlp-http = { endpoint = "http://127.0.0.1:4319/v1/logs", protocol = "json", headers = { Authorization = ' + json.dumps("Bearer " + token) + ' } } }\n'
    updated = previous + suffix.encode()
    assert tomllib.loads(updated.decode())["otel"] == desired
    backup = config.with_name(config.name + ".before-kiwidefender-telemetry")
    # Exclusive backup creation prevents overwriting a previous configuration.
    with backup.open("xb") as output:
        os.fchmod(output.fileno(), stat.S_IRUSR | stat.S_IWUSR)
        output.write(previous)
        output.flush()
        os.fsync(output.fileno())
    config.chmod(0o600)
    atomic(config, updated)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path.home() / ".codex/config.toml")
    parser.add_argument("--token-file", type=Path, required=True)
    args = parser.parse_args()
    configure(args.config, read_private(args.token_file).decode().strip())
    print("Codex telemetry configured; restart Codex to begin exporting call metadata")


if __name__ == "__main__":
    main()
