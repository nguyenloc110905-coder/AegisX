"""Run lab-owned tests against the frozen Linux snapshot and archive each verdict."""

import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET


LAB = Path(__file__).resolve().parents[1]
DESTINATION = Path("/home/aegisx-test/aegisx-baseline")
PROJECTS = {"api": "apps/api", "agent": "apps/agent"}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def copy_contents(source, target):
    """Copy bytes without chmod/copystat across the WSL/Windows filesystem boundary."""
    target.mkdir(parents=True, exist_ok=False)
    for path in sorted(source.rglob("*")):
        destination = target / path.relative_to(source)
        if path.is_dir():
            destination.mkdir(parents=True, exist_ok=True)
        elif path.is_file():
            shutil.copyfile(path, destination)


def main():
    if platform.system() != "Linux" or os.getuid() == 0:
        raise SystemExit("Run under the ordinary Linux test user, not root")
    source = DESTINATION / "source"
    manifest = json.loads((LAB / "baseline/source-manifest.json").read_text(encoding="utf-8"))
    workspace = runpy.run_path(str(LAB / "scripts/workspace.py"))
    workspace["verify"](LAB.parent, manifest)
    workspace["verify"](source, manifest, canonical=True)
    run_id = "RUN-INDEPENDENT-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    output = LAB / "results" / run_id
    output.mkdir(parents=True, exist_ok=False)
    execution = DESTINATION / "independent-runs" / run_id
    copy_contents(LAB / "tests-independent", execution / "tests")
    copy_contents(LAB / "tests-independent", output / "test-source")
    shutil.copyfile(__file__, output / "runner.py")
    catalog = LAB / "ho-so/20-CASE-DOC-LAP.csv"
    shutil.copyfile(catalog, output / catalog.name)
    with catalog.open(encoding="utf-8-sig", newline="") as stream:
        designs = {row["test_id"]: row for row in csv.DictReader(stream)}
    environment = {k: v for k, v in os.environ.items()
                   if not k.startswith("AEGISX_") and k not in
                   ("DATABASE_URL", "VIRTUAL_ENV", "PYTHONPATH", "PYTEST_ADDOPTS", "PYTEST_PLUGINS")}
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    metadata = {"run_id": run_id, "utc_start": datetime.now(timezone.utc).isoformat(),
                "status": "running", "uid": os.getuid(), "platform": platform.platform(),
                "commit": manifest["commit"], "source": str(source),
                "scope": "Independent tests only; ASGI + private SQLite; no PostgreSQL/native/eBPF",
                "coverage_enabled": False, "suites": {},
                "design_sha256": sha256(catalog),
                "test_sources": {str(p.relative_to(output)): sha256(p)
                                 for p in sorted((output / "test-source").rglob("*")) if p.is_file()}}
    report = output / "run.json"

    def save():
        report.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    save()
    rows = []
    infra_error = False
    for suite, project in PROJECTS.items():
        interpreter = source / project / ".venv/bin/python"
        env = {**environment, "PYTHONPATH": str(source / project / "src")}
        junit = output / (suite + "-junit.xml")
        command = [str(interpreter), "-B", "-m", "pytest", "-c", str(execution / "tests/pytest.ini"),
                   str(execution / "tests" / suite), "-vv", "--tb=short",
                   "--basetemp=" + str(execution / (suite + "-tmp")), "--junitxml=" + str(junit)]
        with (output / (suite + "-console.log")).open("w", encoding="utf-8") as log:
            code = subprocess.run(command, cwd=source, env=env, stdout=log,
                                  stderr=subprocess.STDOUT, check=False).returncode
        metadata["suites"][suite] = {"command": command, "exit_code": code,
                                     "python": str(interpreter)}
        infra_error |= code not in (0, 1)
        if junit.is_file():
            for case in ET.parse(junit).getroot().iter("testcase"):
                props = {p.get("name"): p.get("value") for p in case.findall("./properties/property")}
                case_id = props.get("case_id", "")
                failure = case.find("failure")
                error = case.find("error")
                skip = case.find("skipped")
                verdict = "ERROR" if error is not None else "FAIL" if failure is not None else "SKIP" if skip is not None else "PASS"
                detail = error if error is not None else failure if failure is not None else skip
                if case_id not in designs:
                    infra_error = True
                rows.append({"test_id": case_id, "suite": suite, "result": verdict,
                             "run_id": run_id, "name": case.get("name"),
                             "message": detail.get("message", "") if detail is not None else "",
                             "observations": json.dumps(props, ensure_ascii=False),
                             "junit": suite + "-junit.xml", "log": suite + "-console.log"})
        save()
    ids = [row["test_id"] for row in rows]
    if set(ids) != set(designs) or len(ids) != len(set(ids)):
        infra_error = True
    fields = ["test_id", "suite", "result", "run_id", "name", "message", "observations", "junit", "log"]
    with (output / "case-results.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    workspace["verify"](LAB.parent, manifest)
    workspace["verify"](source, manifest, canonical=True)
    counts = {verdict: sum(row["result"] == verdict for row in rows)
              for verdict in ("PASS", "FAIL", "SKIP", "ERROR")}
    metadata.update(status="infrastructure_error" if infra_error else "completed",
                    utc_end=datetime.now(timezone.utc).isoformat(), verdicts=counts,
                    original_hashes_verified=True, snapshot_hashes_verified=True)
    save()
    hashes = {p.relative_to(output).as_posix(): sha256(p)
              for p in sorted(output.rglob("*")) if p.is_file()}
    (output / "artifact-hashes.json").write_text(json.dumps(hashes, indent=2), encoding="utf-8")
    archive = LAB / "ho-so/bang-chung" / run_id
    copy_contents(output, archive)
    print(json.dumps({"run_id": run_id, "verdicts": counts, "archive": str(archive),
                      "status": metadata["status"]}))
    return 2 if infra_error else 1 if counts["FAIL"] or counts["ERROR"] else 0


if __name__ == "__main__":
    sys.exit(main())
