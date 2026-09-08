"""Isolated credential/config preservation check; uses no real account."""
from pathlib import Path
import stat
import tempfile
import tomllib

from setup_codex_telemetry import configure

with tempfile.TemporaryDirectory() as root:
    config = Path(root) / "config.toml"
    original = b'model = "test-model"\n[features]\nexample = true\n'
    config.write_bytes(original)
    configure(config, "s" * 64)
    result = config.read_bytes()
    assert result.startswith(original)
    assert tomllib.loads(result.decode())["otel"]["log_user_prompt"] is False
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    assert config.with_name(config.name + ".before-kiwidefender-telemetry").read_bytes() == original
    configure(config, "s" * 64)
    assert config.read_bytes() == result
    try:
        configure(config, "t" * 64)
        raise AssertionError("silently replaced existing settings")
    except ValueError:
        pass
print("PASS: Codex configuration preserves existing settings, private backup and idempotence")
