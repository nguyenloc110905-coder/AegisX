"""Start two loopback-only API listeners against a separate native-proof database."""
import json
import os
from pathlib import Path
import socket
import subprocess
import time

LAB = Path(__file__).resolve().parents[1]
ROOT = LAB.parent


def main():
    assert os.getuid() != 0
    assert subprocess.run(["systemd-detect-virt", "--vm"], capture_output=True).returncode == 0
    assert "disposable=true" in Path("/etc/aegisx-disposable-lab").read_text()
    private = Path.home() / "native-reports"
    private.mkdir(mode=0o700, exist_ok=True)
    url = (LAB / "work/postgres/url.txt").read_text().strip().removesuffix("/aegisx_test") + "/aegisx_native_test"
    python = ROOT / "apps/api/.venv/bin/python"
    env = {**os.environ, "DATABASE_URL": url, "AEGISX_ENV": "test", "PYTHONDONTWRITEBYTECODE": "1"}
    with (private / "backend-migration.log").open("w") as log:
        subprocess.run([str(python), "-m", "alembic", "upgrade", "head"], cwd=ROOT / "apps/api",
                       env=env, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=120)
    pids = {}
    for port in (58038, 58039):
        with socket.socket() as probe:
            assert probe.connect_ex(("127.0.0.1", port)) != 0, "Refuse to replace an existing listener"
        with (private / f"backend-{port}.log").open("w") as log:
            process = subprocess.Popen([str(python), "-m", "uvicorn", "aegisx_api.main:app", "--host", "127.0.0.1",
                                        "--port", str(port)], cwd=ROOT / "apps/api", env=env,
                                       stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        pids[str(port)] = process.pid
        (private / "backend-pids.json").write_text(json.dumps(pids, indent=2))
        for _ in range(1200):
            if process.poll() is not None:
                raise RuntimeError("API listener failed; inspect its private log")
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        else:
            process.terminate()
            process.wait(timeout=10)
            raise RuntimeError("API startup deadline exceeded")
    (private / "backend-pids.json").write_text(json.dumps(pids, indent=2))
    print("Native-proof API listeners ready on guest loopback ports 58038 and 58039")


if __name__ == "__main__":
    main()
