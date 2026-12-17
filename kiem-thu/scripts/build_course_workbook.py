"""Create editable Excel management snapshot using only Python standard library.

Historical CSVs are imported verbatim. Refuses overwrites to preserve Excel edits.
"""
import argparse
import csv
import json
from pathlib import Path
from xml.etree.ElementTree import Element, SubElement, tostring
from zipfile import ZipFile, ZIP_DEFLATED

LAB = Path(__file__).resolve().parents[1]
COURSE = LAB / "mon-hoc"
NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"


def csv_rows(name):
    with (LAB / "ho-so" / name).open(encoding="utf-8-sig", newline="") as file:
        return list(csv.reader(file))


def col(index):
    result = ""
    while index:
        index, rem = divmod(index - 1, 26)
        result = chr(65 + rem) + result
    return result


def xml(element):
    return tostring(element, encoding="utf-8", xml_declaration=True)


def sheet(rows, status_column=None):
    root = Element("worksheet", xmlns=NS)
    views = SubElement(root, "sheetViews")
    view = SubElement(views, "sheetView", workbookViewId="0")
    SubElement(view, "pane", ySplit="1", topLeftCell="A2", activePane="bottomLeft", state="frozen")
    columns = SubElement(root, "cols")
    for index, heading in enumerate(rows[0], 1):
        width = 22 if any(w in heading.lower() for w in ["id", "status", "result", "suite"]) else 48
        SubElement(columns, "col", min=str(index), max=str(index), width=str(width), customWidth="1")
    data = SubElement(root, "sheetData")
    for r, values in enumerate(rows, 1):
        row = SubElement(data, "row", r=str(r), ht="30" if r == 1 else "60", customHeight="1")
        for c, value in enumerate(values, 1):
            # inlineStr prevents formulas from imported source text being executed.
            cell = SubElement(row, "c", r=f"{col(c)}{r}", t="inlineStr", s="1" if r == 1 else "2")
            node = SubElement(SubElement(cell, "is"), "t")
            node.text = str(value) if value is not None else ""
            node.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
    SubElement(root, "autoFilter", ref=f"A1:{col(len(rows[0]))}{len(rows)}")
    if status_column:
        vals = SubElement(root, "dataValidations", count="1")
        val = SubElement(vals, "dataValidation", type="list", allowBlank="1", showErrorMessage="1",
                         errorTitle="Trạng thái không hợp lệ", error="Chọn trạng thái trong danh sách.",
                         sqref=f"{col(status_column)}2:{col(status_column)}10000")
        SubElement(val, "formula1").text = '"NOT_RUN,PASS,FAIL,SKIP,ERROR,BLOCKED,PENDING_APPROVAL"'
    return xml(root)


def build(output):
    if output.exists():
        raise SystemExit(f"Refusing to overwrite Excel edits: {output}. Use --output with a new filename.")
    cases = [["Case ID", "Requirement", "Title", "Layer", "Technique", "Preconditions", "Input",
              "Steps / Selector", "Expected", "Oracle / Source", "Status", "Owner", "Evidence / Run"]]
    independent = csv_rows("20-CASE-DOC-LAP.csv")
    for values in independent[1:]:
        row = dict(zip(independent[0], values))
        cases.append([row["test_id"], row["req_id"], row["title"], "API/SQLite" if row["suite"] == "api" else "Agent/SQLite",
                      row["technique"], "Fixture riêng; xem source; không dùng DB sản phẩm", row["input"], row["steps"],
                      row["expected"], row["oracle_basis"] + "; " + row["source"], "NOT_RUN", "", "Lịch sử riêng: IndependentRuns; chưa có execution mới"])
    reps = csv_rows("04-KICH-BAN-DAI-DIEN.csv")
    for values in reps[1:]:
        r = dict(zip(reps[0], values))
        cases.append([r["scenario_id"], r["req_id"], r["title"], r["level"], r["technique"], r["preconditions"],
                      "Xem fixture/parametrization của selector", r["steps"] + "; " + r["selector"], r["expected"],
                      r["selector"], "NOT_RUN", "", r["observed"] + "; lịch sử: " + r["status"] + "; " + r["limitations"]])
    collection = json.loads((COURSE / "api/AegisX.postman_collection.json").read_text(encoding="utf-8"))
    for item in collection["item"]:
        case_id, title = item["name"].split(" ", 1)
        req = item["request"]
        assertions = "\n".join(item["event"][-1]["script"]["exec"])
        cases.append([case_id, "COURSE-04-API", title, "API/HTTP", "BVA" if "BVA" in title or "Empty" in title else "EP / state",
                      "DB test; server default limit=100; chạy collection đúng thứ tự", req.get("body", {}).get("raw", "Không body"),
                      req["method"] + " " + req["url"] + "; xem prerequest script trong collection", assertions,
                      "API routes/schemas + hợp đồng idempotency; api/AegisX.postman_collection.json", "NOT_RUN", "", ""])
    cases.extend([
        ["COURSE-E2E-01", "RQ-03; COURSE-04-UI", "Polling outage/recovery", "CLI/E2E đề xuất thay UI", "State transition / recovery",
         "Thầy đã duyệt thay UI ngày 15/12/2026; DB riêng; xem RUNBOOK", "Online → API down → recovery", "../scripts/run_polling_e2e.py",
         "PENDING khi offline, ACKED sau phục hồi; UUID local tồn tại DB, không mất Event", "../ho-so/13-E2E-POLLING.md",
         "NOT_RUN", "", "PASS lịch sử SYS-POLLING-01; phê duyệt phạm vi không thay kết quả mới"],
        ["COURSE-PERF-01", "COURSE-04-PERF", "Synthetic ingestion load", "Performance", "Load / thresholds",
         "Functional gates PASS; không chạy coverage/pytest cùng lúc; DB test", "5 VU; 30s; batch=1; think time 0.2s",
         "k6 run performance/ingestion.js; xem RUNBOOK", "Đề xuất p95<500ms; HTTP lỗi<1%; business lỗi<1%; báo RPS",
         "Ngưỡng đề xuất, cần thống nhất trước khi chạy", "NOT_RUN", "", ""],
    ])
    rubric = [["Course requirement", "From teacher images", "Existing evidence", "Gap / action", "Status", "Owner", "New evidence"]]
    for row in [
        ["COURSE-01", "Giới thiệu/phạm vi/phân công", "ho-so/01,15,24", "Điền tên và phạm vi cuối", "NOT_RUN"],
        ["COURSE-02", "Test Plan & RTM", "ho-so/01,02,03", "Rà mapping; cổng chuyển tầng trong README", "NOT_RUN"],
        ["COURSE-03", "EP/BVA/bảng quyết định + CFG", "ho-so/05,21", "Chọn case/giải thích oracle, branch", "NOT_RUN"],
        ["COURSE-04-UNIT", "Unit test", "Baseline pytest", "Phân loại fixture, chạy theo cổng", "NOT_RUN"],
        ["COURSE-04-INT", "Integration test", "RUN-PG có 3 FAIL", "Xử lý FAIL, retest/regression", "FAIL"],
        ["COURSE-04-API", "Postman export + Newman hoặc REST-assured", "api/*.json mới bổ sung", "Chưa chạy server HTTP thật", "NOT_RUN"],
        ["COURSE-04-UI", "Automation CLI/E2E thay UI đã duyệt", "approval.json; E2E có sẵn", "Đã duyệt ngày 15/12/2026; cần kết quả thực thi", "NOT_RUN"],
        ["COURSE-04-PERF", "JMeter hoặc k6 + kết quả/report", "performance/ingestion.js mới", "Chưa chạy tải", "NOT_RUN"],
        ["COURSE-05", "Code Coverage >90%; pass/fail/bug", "Coverage sheet; Results_1856", "Mọi thành phần Python hiện <90% dòng", "FAIL"],
        ["COURSE-06", "Kết luận", "ho-so/15", "Cập nhật sau nghiệm thu", "NOT_RUN"],
        ["COURSE-07", "Excel/Sheets hoặc Jira+Confluence", "Workbook này", "Điền owner và execution mới; kiểm Excel trên máy người nộp", "NOT_RUN"],
        ["COURSE-08", "PDF/repo/kịch bản; slides ≤12; 15+10 phút", "BAO-CAO-VA-DEMO.md", "Xuất bản cuối và diễn tập", "NOT_RUN"],
    ]:
        rubric.append(row + ["", ""])
    sheets = [
        ("Guide", [["Topic", "Instructions"], ["Snapshot", "15/12/2026; không có test run mới trong workbook; CSV là lịch sử"],
                   ["Primary register", "Từ đợt tới quản lý chính bằng Excel. Không chạy lại generator lên file này."],
                   ["Status", "TestCases NOT_RUN là execution mới; kết quả lịch sử ở sheet riêng."],
                   ["Counting", "Case đại diện có thể trùng inherited; không cộng số dòng các sheet thành test count."],
                   ["New executions", "Thêm mỗi Case ID + Run ID + actual/status/evidence vào NewExecutions; giữ FAIL lịch sử."],
                   ["Missing design", "Inherited có 1856 node ID, chưa phải 1856 test case nghiệp vụ đủ input/expected. Rà source trước khi đưa vào phạm vi môn học."],
                   ["Paths", "Đường dẫn lịch sử giữ nguyên theo CSV; đường dẫn mới xem mon-hoc/RUNBOOK.md."],
                   ["Approval", "CLI/E2E thay UI đã duyệt theo xác nhận người dùng ngày 15/12/2026; xem approval.json."],
                   ["Coverage", "Coverage hiện <90%; xem README và JSON gốc, không dùng severity.py đại diện hệ thống."]], None),
        ("TestCases", cases, 11), ("CourseRTM", rubric, 5),
        ("Requirements", csv_rows("02-YEU-CAU.csv"), None),
        ("RTM", csv_rows("03-RTM.csv"), None),
        ("Inherited", csv_rows("09-DANH-MUC-1856-CASE.csv"), None),
        ("Results_1856", csv_rows("16-KET-QUA-1856-CASE.csv"), None),
        ("IndependentRuns", csv_rows("22-KET-QUA-19-CASE.csv"), None),
        ("Runs", csv_rows("06-LAN-CHAY.csv"), None),
        ("Defects", csv_rows("07-LOI.csv"), None),
        ("Coverage", [["Component", "Line %", "Branch %", "Status >90", "Run ID", "Scope"],
                      ["API", "89.26", "80.50", "FAIL", "RUN-PG-20261214T152624.151811Z", "apps/api/src; Python parent process"],
                      ["Agent", "88.45", "76.44", "FAIL", "RUN-BASELINE-20261214T151812.103566Z", "apps/agent/src; Python parent process"],
                      ["Launcher", "76.26", "69.26", "FAIL", "RUN-BASELINE-20261214T151812.103566Z", "tools/launcher/src; Python parent process"]], None),
        ("Assignments", [["Member", "Role / layer", "Cases / artifacts", "Demo section", "Deadline", "Status"],
                         ["CẦN ĐIỀN", "Phân công theo thành viên thật", "", "", "", "NOT_RUN"]], 6),
        ("NewExecutions", [["Case ID", "Run ID", "Executed at + timezone", "Commit", "Environment", "Actual", "Status", "Evidence", "Defect ID", "Tester"],
                           ["", "", "", "", "", "", "NOT_RUN", "", "", ""]], 7),
        ("NewDefects", [["Defect ID", "Case ID / Run", "Title", "Severity", "Priority", "Preconditions", "Steps", "Expected", "Actual", "Evidence", "Status", "Assignee", "Retest Run", "Regression"],
                        ["", "", "", "", "", "", "", "", "", "", "", "", "", ""]], None),
    ]
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "x", ZIP_DEFLATED) as book:
        content = Element("Types", xmlns="http://schemas.openxmlformats.org/package/2006/content-types")
        SubElement(content, "Default", Extension="rels", ContentType="application/vnd.openxmlformats-package.relationships+xml")
        SubElement(content, "Default", Extension="xml", ContentType="application/xml")
        for name, ctype in [("/xl/workbook.xml", "sheet.main"), ("/xl/styles.xml", "styles")]:
            SubElement(content, "Override", PartName=name, ContentType=f"application/vnd.openxmlformats-officedocument.spreadsheetml.{ctype}+xml")
        workbook = Element("workbook", xmlns=NS, attrib={"xmlns:r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships"})
        nodes = SubElement(workbook, "sheets")
        rels = Element("Relationships", xmlns="http://schemas.openxmlformats.org/package/2006/relationships")
        for i, (name, rows, validation) in enumerate(sheets, 1):
            SubElement(nodes, "sheet", name=name, sheetId=str(i), attrib={"r:id": f"rId{i}"})
            SubElement(rels, "Relationship", Id=f"rId{i}", Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet", Target=f"worksheets/sheet{i}.xml")
            SubElement(content, "Override", PartName=f"/xl/worksheets/sheet{i}.xml", ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml")
            book.writestr(f"xl/worksheets/sheet{i}.xml", sheet(rows, validation))
        SubElement(rels, "Relationship", Id="styles", Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles", Target="styles.xml")
        book.writestr("[Content_Types].xml", xml(content))
        book.writestr("xl/workbook.xml", xml(workbook))
        book.writestr("xl/_rels/workbook.xml.rels", xml(rels))
        book.writestr("_rels/.rels", '<?xml version="1.0" encoding="utf-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="book" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        book.writestr("xl/styles.xml", '''<?xml version="1.0" encoding="utf-8"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts>
<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF17446B"/><bgColor indexed="64"/></patternFill></fill></fills>
<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>''')
    print(f"Created {output}: {len(sheets)} sheets, {len(cases)-1} designed/representative cases; inherited separately.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=COURSE / "AEGISX-TEST-MANAGEMENT.xlsx")
    build(parser.parse_args().output.resolve())
