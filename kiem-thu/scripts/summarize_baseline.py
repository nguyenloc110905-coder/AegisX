"""Archive run evidence and append truthful counts to the testing dossier."""

import argparse
import csv
import hashlib
import json
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET

LAB = Path(__file__).resolve().parents[1]
DOSSIER = LAB / "ho-so"
PROJECTS = {"api": "apps/api", "agent": "apps/agent", "launcher": "tools/launcher"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    args = parser.parse_args()
    if Path(args.run_id).name != args.run_id:
        parser.error("Use a run directory name only")
    origin = LAB / "results" / args.run_id
    meta = json.loads((origin / "run.json").read_text(encoding="utf-8"))
    archive = DOSSIER / "bang-chung" / args.run_id
    archive.mkdir(parents=True, exist_ok=True)
    for file in origin.iterdir():
        if file.is_file() and file.suffix in (".json", ".xml", ".log"):
            shutil.copyfile(file, archive / file.name)
    summary = {"run_id": args.run_id, "uid": meta["uid"], "commit": meta["commit"],
               "postgres_enabled": meta["postgres_enabled"], "suites": {}, "case_results": []}
    register_path = DOSSIER / "06-LAN-CHAY.csv"
    with register_path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        fields = list(reader.fieldnames)
        register = [r for r in reader if not r["run_id"].startswith(args.run_id + "-")]
    for suite, info in meta["suites"].items():
        stats = {"status": info["status"], "exit_code": info.get("exit_code"),
                 "junit": info.get("junit")}
        cov = origin / f"{suite}-coverage.json"
        if cov.is_file():
            coverage = json.loads(cov.read_text(encoding="utf-8"))
            totals = coverage["totals"]
            stats["coverage"] = totals
            stats["coverage"]["line_percent"] = 100 * totals["covered_lines"] / totals["num_statements"] if totals["num_statements"] else None
            stats["coverage"]["branch_percent"] = 100 * totals["covered_branches"] / totals["num_branches"] if totals["num_branches"] else None
            stats["lowest_coverage_files"] = sorted(
                [{"file": name, **item["summary"]} for name, item in coverage["files"].items()
                 if item["summary"]["num_statements"] >= 30],
                key=lambda item: item["percent_covered"])[:8]
        junit_path = origin / f"{suite}-junit.xml"
        if junit_path.is_file():
            for case in ET.parse(junit_path).getroot().iter("testcase"):
                fail, error, skip = case.find("failure"), case.find("error"), case.find("skipped")
                issue = fail if fail is not None else error if error is not None else skip
                status = "FAIL" if fail is not None else "ERROR" if error is not None else "SKIP" if skip is not None else "PASS"
                node = PROJECTS[suite] + "/" + case.get("classname", "").replace(".", "/") + ".py::" + case.get("name", "")
                summary["case_results"].append({"suite": suite, "nodeid": node, "result": status,
                    "message": issue.get("message", "") if issue is not None else ""})
        summary["suites"][suite] = stats
        j = info.get("junit", {})
        register.append({"run_id": args.run_id + "-" + suite,
                         "utc_start": meta["utc_start"], "commit": meta["commit"],
                         "environment": meta["platform"] + "; uid=" + str(meta["uid"]),
                         "scope": suite + (" full suite with PostgreSQL" if meta["postgres_enabled"] else " full suite without PostgreSQL"),
                         "command": json.dumps(info.get("command", info.get("sync_command")), ensure_ascii=False),
                         "collected": j.get("tests", ""), "passed": j.get("passed", ""),
                         "failed": j.get("failures", ""), "skipped": j.get("skipped", ""),
                         "errors": j.get("errors", ""), "exit_code": info.get("exit_code", info.get("sync_exit_code", "")),
                         "evidence": archive.relative_to(LAB.parent).as_posix(),
                         "limitations": info["status"] + "; no native opt-in; coverage excludes subprocess execution"})
    with register_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(register)
    summary["artifact_hashes"] = [{"file": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                                  for p in archive.iterdir() if p.is_file() and p.name != "summary.json"]
    (archive / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    compact = {name: {"status": item["status"], "junit": item["junit"],
                      "line_percent": item.get("coverage", {}).get("line_percent"),
                      "branch_percent": item.get("coverage", {}).get("branch_percent")}
               for name, item in summary["suites"].items()}
    print(json.dumps({"run_id": args.run_id, "suites": compact}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
