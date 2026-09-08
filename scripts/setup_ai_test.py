#!/usr/bin/env python3
import tempfile
from pathlib import Path
from setup_ai import install

with tempfile.TemporaryDirectory() as root:
    target = Path(root)
    assert install("both", target) == 4
    assert not list(target.iterdir())
    assert install("both", target, True) == 4
    assert install("both", target, True) == 0
    path = target / ".agents/skills/kiwidefender-investigate/SKILL.md"
    path.write_text("Existing user customization")
    try:
        install("both", target, True)
        raise AssertionError("overwrote existing skill")
    except ValueError:
        assert path.read_text() == "Existing user customization"
print("PASS: skill installation preview, both clients, idempotence and overwrite refusal")
