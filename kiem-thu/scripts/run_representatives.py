"""Run reviewed, bounded examples inherited from AegisX; never run native gates."""

import argparse
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import runpy
import subprocess
import sys
import xml.etree.ElementTree as ET


LAB = Path(__file__).resolve().parents[1]
PROJECTS = {"api": "apps/api", "agent": "apps/agent", "launcher": "tools/launcher"}


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=LAB / "work/linux-ready/source")
    parser.add_argument("--scenarios", nargs="+", default=[f"SCN-{i:02}" for i in range(1, 11)])
    parser.add_argument("--run", action="store_true", help="Execute; default only lists selectors")
    args = parser.parse_args()
    rows = read_csv(LAB / "ho-so/04-KICH-BAN-DAI-DIEN.csv")
    selected = [row for row in rows if row["scenario_id"] in args.scenarios]
    if set(args.scenarios) - {row["scenario_id"] for row in selected}:
        parser.error("Unknown scenario ID")
    if any(row["scenario_id"] not in {f"SCN-{i:02}" for i in range(1, 11)} for row in selected):
        parser.error("Only reviewed component scenarios SCN-01..SCN-10 are supported")
    grouped = {}
    for row in selected:
        suite = next(name for name, project in PROJECTS.items() if row["selector"].startswith(project + "/"))
        selector = row["selector"].removesuffix("::")
        grouped.setdefault(suite, []).append(selector)
        print(row["scenario_id"], selector)
    if not args.run:
        return 0
    if platform.system() != "Linux":
        parser.error("Execute inside Ubuntu/WSL2")
    source = args.source.expanduser().resolve()
    if source == LAB.parent or not source.is_relative_to(LAB / "work"):
        parser.error("This runner requires a prepared snapshot inside kiem-thu/work")
    workspace = runpy.run_path(str(LAB / "scripts/workspace.py"))
    manifest = json.loads((LAB / "baseline/source-manifest.json").read_text(encoding="utf-8"))
    workspace["verify"](LAB.parent, manifest)
    workspace["verify"](source, manifest, canonical=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    run_id = "RUN-REP-" + stamp
    output = LAB / "results" / run_id
    output.mkdir(parents=True, exist_ok=False)
    metadata = {"run_id": run_id, "commit": manifest["commit"], "utc_start": stamp,
                "source": str(source), "platform": platform.platform(), "uid": os.getuid(),
                "scenarios": args.scenarios, "suites": {},
                "scope": "Selected component tests with fake clients/transports and temporary SQLite; not full baseline or native acceptance"}
    environment = os.environ.copy()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    exit_code = 0
    report = output / "run.json"
    for suite, selectors in grouped.items():
        project = PROJECTS[suite]
        interpreter = source / project / ".venv/bin/python"
        xml = output / f"{suite}-junit.xml"
        command = [str(interpreter), "-B", "-m", "pytest", *selectors, "-q", "-rA",
                   "--junitxml=" + str(xml)]
        info = {"command": command, "cwd": str(source), "status": "started"}
        metadata["suites"][suite] = info
        report.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        print("Running", suite, "->", output, flush=True)
        with (output / f"{suite}-console.log").open("w", encoding="utf-8") as log:
            result = subprocess.run(command, cwd=source, env=environment, stdout=log,
                                    stderr=subprocess.STDOUT, check=False)
        info.update(status="completed", exit_code=result.returncode)
        if xml.is_file():
            suites = list(ET.parse(xml).getroot().iter("testsuite"))
            info["junit"] = {key: sum(int(s.get(key, 0)) for s in suites)
                             for key in ("tests", "failures", "errors", "skipped")}
            info["junit"]["passed"] = (info["junit"]["tests"] - info["junit"]["failures"]
                                       - info["junit"]["errors"] - info["junit"]["skipped"])
        print(suite, info.get("junit", {}), "exit", result.returncode, flush=True)
        exit_code = exit_code or result.returncode
        report.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    workspace["verify"](LAB.parent, manifest)
    print("Evidence:", output)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
