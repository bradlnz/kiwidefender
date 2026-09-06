#!/usr/bin/env python3
"""Real clamd interoperability with a private harmless test database, not a malware efficacy test.
Install clamd separately. Does not download signatures, scan host files or execute uploads.
"""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


def main():
    executable = shutil.which("clamd") or "/usr/sbin/clamd"
    if not Path(executable).is_file():
        raise SystemExit("clamd must be installed for this integration test")
    subprocess.run([executable, "--version"], check=True)
    with tempfile.TemporaryDirectory(prefix="kiwi-av-") as root:
        base = Path(root)
        database = base / "db"
        database.mkdir()
        # Standard inert antivirus test text. It is not executable malware.
        marker = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        digest = hashlib.md5(marker, usedforsecurity=False).hexdigest()
        (database / "fixture.hdb").write_text(f"{digest}:{len(marker)}:KiwiDefender-Harmless-Eicar-Test\n")
        socket = base / "clamd.sock"
        config = base / "clamd.conf"
        config.write_text("\n".join([
            f"LocalSocket {socket}", "LocalSocketMode 600", f"DatabaseDirectory {database}",
            "Foreground yes", "MaxThreads 2", "MaxQueue 4", "SelfCheck 0",
            "StreamMaxLength 8M", "MaxFileSize 8M", "MaxScanSize 8M",
            "MaxRecursion 5", "MaxFiles 64", "MaxScanTime 2000",
            "AlertExceedsMax yes", "AlertEncrypted yes", "ScanArchive yes", "ScanPE yes",
        ]) + "\n")
        with (base / "log").open("w+") as log:
            process = subprocess.Popen([executable, "-c", str(config)], stdout=log, stderr=log)
            try:
                for _ in range(200):
                    if process.poll() is not None:
                        raise RuntimeError("test clamd failed to start")
                    if socket.exists():
                        break
                    time.sleep(0.05)
                else:
                    raise RuntimeError("test clamd readiness deadline expired")
                env = dict(os.environ, KIWI_TEST_CLAMD_SOCKET=str(socket))
                subprocess.run(["go", "test", "-race", "-count=1", "-v", "-run", "TestRealClamdOptIn", "./pkg/inspection"], env=env, check=True)
                print("PASS: real local clamd framing and harmless-fixture detection; production signature coverage NOT tested")
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                log.seek(0)
                print(log.read())


if __name__ == "__main__":
    main()
