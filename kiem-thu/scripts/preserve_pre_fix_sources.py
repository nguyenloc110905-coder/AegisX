"""Preserve only pre-fix files whose bytes match recorded failing runs."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile

LAB = Path(__file__).resolve().parents[1]
ROOT = LAB.parent


def main():
    selections = [
        ("QA-007", LAB / "results/RUN-STRICT-BEFORE-API-20261223T160615.398859Z/run.json",
         ["apps/api/src/aegisx_api/services/telemetry_ingestion.py"]),
        ("QA-008", LAB / "work/native-vm/qa008-before-run.json",
         ["apps/agent/src/aegisx_agent/realtime/source.py", "apps/agent/src/aegisx_agent/realtime/coordinator.py"]),
    ]
    target = LAB / "work/native-vm/pre-fix-sources.tar.gz"
    records = []
    with tarfile.open(target, "w:gz") as archive:
        def add(relative, content):
            entry = tarfile.TarInfo("PRE-FIX-SOURCES/" + relative)
            entry.mode, entry.size = 0o644, len(content)
            archive.addfile(entry, io.BytesIO(content))

        for bug, filename, paths in selections:
            run = json.loads(filename.read_text())
            for path in paths:
                expected = run["source_files"][path]
                result = subprocess.run(["git", "-c", "safe.directory=" + str(ROOT), "show", "HEAD:" + path],
                                        cwd=ROOT, capture_output=True, check=True)
                normalized = result.stdout.replace(b"\r\n", b"\n")
                candidates = {"Git bytes": result.stdout, "LF": normalized,
                              "CRLF": normalized.replace(b"\n", b"\r\n")}
                matching = [(label, data) for label, data in candidates.items()
                            if hashlib.sha256(data).hexdigest() == expected]
                assert matching, "HEAD is not the recorded pre-fix file: " + path
                representation, content = matching[0]
                add(bug + "/" + path, content)
                records.append({"bug": bug, "run_id": run["run_id"], "file": path, "sha256": expected,
                                "retrieved_from": "Git HEAD; verified against failing run hash",
                                "line_endings": representation})
        add("manifest.json", json.dumps(records, indent=2).encode())
    print(target, "verified pre-fix files:", len(records))


if __name__ == "__main__":
    main()
