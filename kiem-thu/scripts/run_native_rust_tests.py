"""Execute every compiled Rust test, including the root-staged opt-in native test."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

LAB = Path(__file__).resolve().parents[1]


def main():
    assert os.getuid() != 0
    output = LAB / "results" / ("RUST-NATIVE-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ"))
    output.mkdir()
    messages = [json.loads(line) for line in (Path.home() / "native-build-logs/rust-test-artifacts.jsonl").read_text().splitlines()]
    artifacts = {message["executable"]: message for message in messages if message.get("reason") == "compiler-artifact" and message.get("executable") and message["profile"].get("test")}
    assert artifacts
    temporary = Path.home() / "native-tmp"
    temporary.mkdir(mode=0o700, exist_ok=True)
    env = {**os.environ, "TMPDIR": str(temporary),
           "AEGISX_NATIVE_PROVENANCE_VM_ID": Path("/etc/machine-id").read_text().strip()}
    results = []
    for executable, message in sorted(artifacts.items()):
        name = message["target"]["name"]
        program = Path("/opt/aegisx-provenance-lab/provenance-native-test") if name == "provenance_native" else Path(executable)
        assert hashlib.sha256(program.read_bytes()).digest() == hashlib.sha256(Path(executable).read_bytes()).digest()
        command = [str(program), "--include-ignored", "--test-threads=1", "--nocapture"]
        # The native test deliberately sets RLIMIT_FSIZE=0. A pipe preserves
        # that hardening; only this external parent writes the regular log file.
        result = subprocess.run(command, cwd=LAB.parent / "components/ebpf-helper", env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
        (output / (name + ".log")).write_bytes(result.stdout)
        text = result.stdout.decode(errors="replace")
        match = re.search(r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out", text)
        counts = dict(zip(["passed", "failed", "ignored", "measured", "filtered"], map(int, match.groups()[1:]))) if match else {}
        results.append({"target": name, "executable": str(program), "exit": result.returncode, "counts": counts,
                        "sha256": hashlib.sha256(program.read_bytes()).hexdigest()})
    accepted = all(item["exit"] == 0 and item["counts"] and not any(item["counts"][key] for key in ("failed", "ignored", "filtered")) for item in results)
    report = {"accepted": accepted, "targets": results, "native_included": any(item["target"] == "provenance_native" for item in results)}
    report["accepted"] = accepted and report["native_included"]
    (output / "results.json").write_text(json.dumps(report, indent=2))
    print(output.name, json.dumps(report, indent=2))
    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
