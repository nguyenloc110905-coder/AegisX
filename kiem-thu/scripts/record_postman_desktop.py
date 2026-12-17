"""Record observed Desktop Runner results; this is NOT Postman's native JSON export."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import xml.etree.ElementTree as ET

from course_coverage_gate import LAB, require_coverage_gate


def parse_ui(text, collection):
    """Require every request, status and passed assertion visible in the Desktop UI."""
    assert "Passed19" in text and "Failed0" in text and "Errors0" in text, "UI totals not passing"
    pattern = re.compile(r"(?m)^(COURSE-API-\d{2}) ([^\n]+)\n(http://127\.0\.0\.1:8765/[^\n]+)\n(\d{3})\n(\d+) ms\n[^\n]+\n(\d+)\n")
    matches = list(pattern.finditer(text))
    assert len(matches) == 10, "Need all 10 request results observed in UI"
    rows = []
    for index, (match, item) in enumerate(zip(matches, collection["item"], strict=True)):
        case_id, title, url, status, milliseconds, count = match.groups()
        assert item["name"] == case_id + " " + title, "UI request order/name differs"
        script = "\n".join(line for event in item.get("event", []) if event["listen"] == "test" for line in event["script"]["exec"])
        expected = re.findall(r"pm\.test\('([^']+)'", script)
        block = text[match.end():matches[index + 1].start() if index + 1 < len(matches) else text.index("Open Folder", match.end())]
        actual = re.findall(r"(?m)^PASS\n([^\n]+)$", block)
        assert actual == expected and len(actual) == int(count), "UI assertion names/count differ"
        assert f"{case_id}: HTTP {status}" in actual, "HTTP result not asserted"
        rows.append({"case_id": case_id, "title": title, "method": item["request"]["method"], "url": url,
                     "http_status": int(status), "response_ms": int(milliseconds), "assertions": actual,
                     "assertions_passed": len(actual), "result": "PASS"})
    assert sum(row["assertions_passed"] for row in rows) == 19
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args()
    folder = args.run_dir.resolve()
    assert folder.is_relative_to((LAB / "results").resolve())
    gate = require_coverage_gate()
    info = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    assert info["execution_surface"] == "Postman Desktop Collection Runner"
    assert info["unit_integration_coverage_gate"] == gate["run_id"]
    assert info["candidate_manifest_sha256"] == gate["candidate_manifest_sha256"]
    collection_path = LAB / "mon-hoc/api/AegisX.postman_collection.json"
    assert hashlib.sha256(collection_path.read_bytes()).hexdigest() == info["collection_sha256"]
    text = (folder / "ui-visible-text-bottom.txt").read_text(encoding="utf-8")
    rows = parse_ui(text, json.loads(collection_path.read_text(encoding="utf-8")))
    database = json.loads((folder / "database-check.json").read_text())
    assert database["status"] == "PASS" and database["events"] == 200 and database["devices"] == 1
    assert database["database"] == info["server"]["database"]
    for name in ["01-runner-configuration.png", "02-desktop-run-results.png", "03-export-plan-restriction.png", "04-desktop-boundary-results.png"]:
        assert (folder / name).is_file(), name
    observed = {"format": "UI observation derived by our recorder; NOT a native Postman run export",
                "source": "Visible Postman Desktop Collection Runner, plus original screenshots/text",
                "native_export": "BLOCKED_BY_PLAN_UPGRADE_DIALOG", "requests": rows,
                "requests_total": 10, "assertions_passed": 19, "failures": 0, "errors": 0,
                "ui_duration": re.search(r"Duration\n([^\n]+)\nAll tests",text).group(1),
                "ui_average_response_ms": int(re.search(r"Avg\. Resp\. Time\n(\d+) ms",text).group(1))}
    (folder / "ui-observations.json").write_text(json.dumps(observed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with (folder / "request-results.csv").open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["Case ID", "Method", "HTTP", "Assertions passed", "Response ms", "Result", "Title"])
        for row in rows:
            writer.writerow([row["case_id"], row["method"], row["http_status"], row["assertions_passed"], row["response_ms"], row["result"], row["title"]])
    # JUnit is explicitly converted from UI observations, never labelled native export.
    suite = ET.Element("testsuite", name="Postman Desktop UI observations (converted)", tests="19", failures="0", errors="0", skipped="0")
    for row in rows:
        for name in row["assertions"]:
            ET.SubElement(suite, "testcase", name=row["case_id"] + " " + name, classname="postman_desktop_ui_observation")
    ET.ElementTree(suite).write(folder / "postman-desktop-junit.xml", encoding="utf-8", xml_declaration=True)
    info.update(status="completed", exit_code=0, utc_end=datetime.now(timezone.utc).isoformat(),
                result="PASS", observed_requests=10, observed_assertions=19, native_export=False,
                export_limitation="Postman displayed an upgrade requirement for native run JSON export",
                evidence_format="Original Desktop UI screenshots/text + our derived CSV/JSON/JUnit; not native Postman export",
                suites={"postman-desktop":{"status":"completed", "exit_code":0,
                         "junit":{"tests":19,"passed":19,"failures":0,"errors":0,"skipped":0}}})
    (folder / "run.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    for name in ["latest-postman-desktop.json", "latest-http.json"]:
        (LAB / "mon-hoc" / name).write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    target = LAB / "ho-so/bang-chung" / folder.name
    target.mkdir(parents=True, exist_ok=True)
    for source in folder.iterdir():
        if source.is_file():
            dest = target / source.name
            if dest.exists():
                assert dest.read_bytes() == source.read_bytes(), "Do not overwrite historical evidence"
            else:
                shutil.copyfile(source, dest)
    print(json.dumps({"run_id":info["run_id"],"desktop":"PASS","requests":10,"assertions":19,"native_export":False}))


if __name__ == "__main__":
    main()
