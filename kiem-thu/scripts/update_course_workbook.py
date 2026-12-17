"""Append course evidence to Excel while preserving manually edited sheets."""
from datetime import datetime, timezone
import csv
import hashlib
import json
from pathlib import Path
import shutil
import re
import sys
import xml.etree.ElementTree as ET

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/"work/course-python"))
from openpyxl import load_workbook
from openpyxl.styles import Font, PatternFill, Alignment


def main():
    path=LAB/"mon-hoc/AEGISX-TEST-MANAGEMENT.xlsx"
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    backup=LAB/"results"/("EXCEL-BACKUP-"+stamp+".xlsx")
    backup.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(path,backup)
    book=load_workbook(path)
    for row in book["Guide"]:
        if row[0].value == "Approval":
            row[1].value="CLI/E2E thay UI đã được duyệt theo xác nhận người dùng ngày 15/12/2026; approval.json."
        if row[0].value == "Snapshot":
            row[1].value="Cập nhật execution thực tế theo CourseRuns/CourseExecutions; lịch sử CSV giữ riêng."
    for row in book["CourseRTM"]:
        if row[0].value == "COURSE-04-UI":
            row[1].value="Automation CLI/E2E thay UI đã duyệt"
            row[2].value="approval.json; xác nhận người dùng trong hội thoại"
            row[3].value="Đã duyệt phạm vi; kết quả thực thi theo CourseExecutions"
            if row[4].value == "PENDING_APPROVAL": row[4].value="NOT_RUN"
    for row in book["TestCases"]:
        if row[0].value == "COURSE-E2E-01":
            row[3].value="Automation CLI/E2E thay UI đã duyệt"
            row[5].value="DB riêng; thầy đã duyệt thay UI ngày 15/12/2026; xem RUNBOOK"
            if row[10].value == "PENDING_APPROVAL": row[10].value="NOT_RUN"
    for name,header in [
        ("CourseRuns",["Run ID","Phase","Suite","Candidate SHA256","Started UTC","Ended UTC","PASS","FAIL","SKIP","ERROR","Exit","Evidence"]),
        ("CourseExecutions",["Case ID","Run ID","Phase","Suite","Selector","Result","Actual / message","Seconds","Evidence"]),
        ("CourseDesign",["Case ID","Title / selector","Technique","Expected / design contract","Source","Owner"]),
    ]:
        if name not in book:
            book.create_sheet(name).append(header)
    run_sheet=book["CourseRuns"]; exec_sheet=book["CourseExecutions"]; design_sheet=book["CourseDesign"]
    known_runs={(r[0],r[2]) for r in run_sheet.iter_rows(min_row=2,values_only=True)}
    known_exec={(r[0],r[1],r[3],r[4]) for r in exec_sheet.iter_rows(min_row=2,values_only=True)}
    known_design={r[0] for r in design_sheet.iter_rows(min_row=2,values_only=True)}
    inherited={}
    with (LAB/"ho-so/09-DANH-MUC-1856-CASE.csv").open(encoding="utf-8-sig",newline="") as file:
        for r in csv.DictReader(file): inherited[r["nodeid"]]=r["test_id"]
    projects={"api":"apps/api","agent":"apps/agent","launcher":"tools/launcher"}
    for folder in sorted((LAB/"results").glob("RUN-COURSE-*")):
        metadata=folder/"run.json"
        if not metadata.exists(): continue
        info=json.loads(metadata.read_text(encoding="utf-8"))
        for suite,details in info.get("suites",{}).items():
            key=(folder.name,suite)
            counts=details.get("junit",{})
            if key not in known_runs and details.get("status") == "completed":
                run_sheet.append([folder.name,info.get("phase"),suite,info.get("candidate_manifest_sha256"),info.get("utc_start"),info.get("utc_end"),
                    counts.get("passed"),counts.get("failures"),counts.get("skipped"),counts.get("errors"),details.get("exit_code"),str(folder.relative_to(LAB))])
                known_runs.add(key)
            junit=folder/(suite+"-junit.xml")
            if not junit.exists(): continue
            for case in ET.parse(junit).getroot().iter("testcase"):
                props={p.get("name"):p.get("value") for p in case.iter("property")}
                selector=projects.get(suite,"")+"/"+case.get("classname","").replace(".","/")+".py::"+case.get("name","")
                named=re.search(r"COURSE-API-\d+",case.get("name",""))
                case_id=props.get("case_id") or (named.group(0) if named else None) or inherited.get(selector) or "COURSE-TECH-"+hashlib.sha256(selector.encode()).hexdigest()[:12].upper()
                result="PASS"; message="Assertions passed"
                for tag,status in [("skipped","SKIP"),("failure","FAIL"),("error","ERROR")]:
                    child=case.find(tag)
                    if child is not None:
                        result=status; message=child.get("message") or (child.text or "")[:1500]
                key=(case_id,folder.name,suite,selector)
                if key not in known_exec:
                    exec_sheet.append([case_id,folder.name,info.get("phase"),suite,selector,result,message,float(case.get("time","0")),str(junit.relative_to(LAB))])
                    known_exec.add(key)
                if case_id.startswith("COURSE-WB-") and case_id not in known_design:
                    design_sheet.append([case_id,case.get("name"),"EP / BVA / CFG / fault injection",props.get("design"),case.get("file"),""])
                    known_design.add(case_id)
    # Update designed cases from current successful/failed executions; keep every
    # execution row and the historical source sheets intact.
    for row in book["TestCases"].iter_rows(min_row=2):
        case_id=row[0].value
        matches=[r for r in exec_sheet.iter_rows(min_row=2,values_only=True) if r[0] == case_id]
        if matches:
            latest=matches[-1]
            row[10].value=latest[5]
            row[12].value=str(latest[1])+"; "+str(latest[8])
    for latest_name,case_id in [("latest-e2e.json","COURSE-E2E-01"),("latest-load.json","COURSE-PERF-01")]:
        file=LAB/"mon-hoc"/latest_name
        if file.exists():
            info=json.loads(file.read_text())
            status=info.get("status") if latest_name.startswith("latest-e2e") else ("PASS" if info.get("exit_code") == 0 else "FAIL")
            for row in book["TestCases"].iter_rows(min_row=2):
                if row[0].value == case_id:
                    row[10].value=status
                    row[12].value=info["run_id"]+"; ho-so/bang-chung/"+info["run_id"]+"/run.json"
    for row in book["CourseRTM"].iter_rows(min_row=2):
        mapping={"COURSE-04-UNIT":"latest-unit.json","COURSE-04-INT":"latest-full.json","COURSE-04-API":"latest-http.json","COURSE-04-UI":"latest-e2e.json","COURSE-04-PERF":"latest-load.json"}
        name=mapping.get(row[0].value)
        if name and (LAB/"mon-hoc"/name).exists():
            info=json.loads((LAB/"mon-hoc"/name).read_text())
            status=info.get("status") if name == "latest-e2e.json" else ("PASS" if info.get("exit_code") == 0 else "FAIL")
            row[4].value=status
            row[6].value=info["run_id"]
    # Approval alone is never automatically a PASS execution.
    for sheet in [run_sheet,exec_sheet,design_sheet]:
        sheet.freeze_panes="A2"
        sheet.auto_filter.ref=sheet.dimensions
        for cell in sheet[1]:
            cell.font=Font(color="FFFFFF",bold=True)
            cell.fill=PatternFill("solid",fgColor="17446B")
        for row in sheet:
            for cell in row: cell.alignment=Alignment(vertical="top",wrap_text=True)
        for column in sheet.columns:
            sheet.column_dimensions[column[0].column_letter].width=24 if column[0].column <= 4 else 48
    book.save(path)
    print("Updated",path,"; backup",backup)


if __name__ == "__main__": main()
