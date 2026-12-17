"""Update Excel and evidence for the strict gate without touching PDF/slides/demo."""
import csv
import json
from pathlib import Path
import shutil
import sys
import xml.etree.ElementTree as ET

from course_coverage_gate import LAB, require_coverage_gate

sys.path.insert(0, str(LAB / "work/course-python"))
from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font, PatternFill


def main():
    gate = require_coverage_gate()
    import update_course_workbook
    update_course_workbook.main()  # Backs up workbook and appends every run, including failures.
    course = LAB / "mon-hoc"
    book = load_workbook(course / "AEGISX-TEST-MANAGEMENT.xlsx")
    for name in ["UnitIntegrationGate", "CurrentDesign"]:
        if name in book:
            del book[name]  # Derived sheets, not manual assignments/history.
    sheet = book.create_sheet("UnitIntegrationGate")
    sheet.append(["Package", "Statement %", "Branch %", "Combined %", "Gate", "Coverage run", "Scope"])
    for suite, data in gate["components"].items():
        sheet.append([suite, data["line_percent"], data["branch_percent"], data["totals"]["percent_covered"],
                      "PASS >90% statement AND combined", gate["run_id"], "Unit/full regression/component; branch reported separately"])
    design = book.create_sheet("CurrentDesign")
    design.append(["Case ID", "Requirement", "Layer", "Title", "Preconditions", "Input", "Steps / selector", "Expected", "Technique", "Source", "Latest status", "Evidence"])
    with (LAB / "ho-so/20-CASE-DOC-LAP.csv").open(encoding="utf-8-sig", newline="") as file:
        independent = {r["test_id"]: r for r in csv.DictReader(file)}
    extra = {}
    run_ids = {gate["run_id"]}
    for suite in ["api", "agent", "launcher"]:
        info = json.loads((course / f"latest-extra-{suite}.json").read_text())
        extra[suite] = info["suites"][suite]["junit"]
        run_ids.add(info["run_id"])
        for case in ET.parse(LAB / "results" / info["run_id"] / (suite + "-junit.xml")).getroot().iter("testcase"):
            props = {p.get("name"): p.get("value") for p in case.iter("property")}
            case_id = props["case_id"]
            old = independent.get(case_id, {})
            name, source = case.get("name", ""), case.get("file", "")
            status = "SKIP" if case.find("skipped") is not None else "FAIL" if any(case.find(t) is not None for t in ["failure", "error"]) else "PASS"
            design.append([case_id, old.get("req_id", "COURSE-03; COURSE-04-UNIT/INT"), suite, old.get("title", name),
                           "Fixture cô lập; xem source để biết SQLite thật hay dependency giả",
                           old.get("input", name.split("[", 1)[1].rstrip("]") if "[" in name else "Fixture cố định trong source"),
                           old.get("steps", source + "::" + name), old.get("expected", props.get("design", name)),
                           old.get("technique", "EP / BVA / fault injection / state"), old.get("source", source), status,
                           "ho-so/bang-chung/" + info["run_id"] + "/" + suite + "-junit.xml"])
    for row in book["CourseRTM"].iter_rows(min_row=2):
        if row[0].value == "COURSE-05":
            row[4].value = "PASS: UNIT/INTEGRATION GATE"
            row[6].value = gate["run_id"]
        if row[0].value in {"COURSE-04-API", "COURSE-04-UI", "COURSE-04-PERF"}:
            row[4].value = "HISTORICAL PASS; RERUN AFTER NEW GATE PENDING"
    book["DeliveryChecklist"].append(["Unit/Integration pre-API coverage gate", "PASS", gate["run_id"] + "; all three packages >90% statement AND combined"])
    book["DeliveryChecklist"].append(["Downstream execution under new gate", "NOT_RUN", "Historical Newman/E2E/k6 results retained; rerun in order when needed"])
    for target in [sheet, design]:
        target.freeze_panes = "A2"
        target.auto_filter.ref = target.dimensions
        for cell in target[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="17365D")
        for row in target:
            for cell in row:
                cell.alignment = Alignment(wrap_text=True, vertical="top")
        for col in target.columns:
            target.column_dimensions[col[0].column_letter].width = 38
    book.save(course / "AEGISX-TEST-MANAGEMENT.xlsx")
    # Archive all new runs, including the new fixture failure and failed target measurement.
    for folder in (LAB / "results").glob("RUN-COURSE-*20261216T*"):
        for source in folder.rglob("*"):
            if not source.is_file():
                continue
            if folder.name != gate["run_id"] and any(p.endswith("-coverage") for p in source.relative_to(folder).parts[:-1]):
                continue
            target = LAB / "ho-so/bang-chung" / folder.name / source.relative_to(folder)
            if target.exists():
                assert target.read_bytes() == source.read_bytes(), str(target)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
    for directory in [LAB / "tests-course", LAB / "tests-independent"]:
        for source in directory.rglob("*"):
            if source.is_file() and source.suffix in {".py", ".ini"}:
                target = course / "test-source" / source.relative_to(LAB)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
    path = course / "course-summary.json"
    summary = json.loads(path.read_text(encoding="utf-8"))
    summary["unit_integration_gate"] = {"status": "PASS", "run_id": gate["run_id"], "components": gate["components"],
                                        "downstream_under_new_gate": "NOT_RUN", "threshold": "statement >90 AND combined >90 per package"}
    summary["extra"] = {k: sum(d[k] for d in extra.values()) for k in ["tests", "passed", "failures", "errors", "skipped"]}
    summary["distinct_pytest"] = {k: summary["full"][k] + summary["extra"][k] for k in ["tests", "passed", "skipped"]}
    summary["new_fixture_failure"] = "RUN-COURSE-EXTRA-20261216T185104.034316Z: TypeAdapter required for discriminated union; assertion unchanged; retained and retested"
    path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    import update_course_members_and_rationale
    update_course_members_and_rationale.main()
    print("Strict gate evidence updated; PDF/slides/demo unchanged")


if __name__ == "__main__":
    main()
