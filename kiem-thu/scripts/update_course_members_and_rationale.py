"""Update confirmed roster and case rationale only; keep reports and execution history."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sys

LAB = Path(__file__).resolve().parents[1]
COURSE = LAB / "mon-hoc"
sys.path.insert(0, str(LAB / "work/course-python"))
from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font, PatternFill

GROUPS = {
    "ingestion_resilience": ("Lỗi correlation/promotion tùy chọn hoặc replay không được làm mất Event/Detection đã lưu hay đếm sai duplicate.", "Integration SQLite / fault injection / invariant", "SQLite thật, correlation/promotion được giả lập; không phải API HTTP triển khai."),
    "response_safety": ("Sai nhận diện tiến trình hoặc lỗi signal/audit có thể báo đã freeze/thaw sai và mất trạng thái bảo vệ.", "Unit / EP lỗi / bounded traversal", "Proc và signaller giả; không gửi tín hiệu thật tới tiến trình host."),
    "command_validation": ("Đầu vào bằng chứng không hợp lệ có thể gây nhận diện sai hành vi.", "EP / BVA / phân nhánh parser", "Chỉ phân tích dữ liệu; không chạy chuỗi lệnh."),
    "scan_presentation": ("Parser hoặc output có thể mất/bịa bằng chứng khi mẫu hỏng hay đổi định dạng.", "EP / dữ liệu hỏng / hợp đồng text-JSON", "Mẫu tĩnh; không kết luận malware efficacy."),
    "journal_boundaries": ("Lỗi lưu/quota/schema có thể làm mất hoặc đổi trạng thái Event đã lưu bền.", "BVA / state transition / fault injection SQLite", "DB tạm; không mô phỏng mất điện."),
    "legacy_delivery": ("Fallback sai schema hoặc sai trạng thái có thể nhận dữ liệu mới hay mất hàng đợi cũ.", "EP schema / state / rollback", "Chỉ hợp đồng delivery-only đã nêu trong source."),
    "transport_boundaries": ("Framing/handshake sai có thể làm hỏng bằng chứng hoặc rò tài nguyên.", "BVA / protocol state / fault injection", "Socket cục bộ; helper giả, không chứng minh native/eBPF."),
    "installer_contracts": ("Receipt/helper không tin cậy hoặc transaction dở dang có thể kích hoạt sai hay mất consent cũ.", "EP trust / decision / rollback", "Runner đặc quyền và metadata root được giả lập."),
    "feature_consent": ("Thiếu xác nhận hoặc lỗi activation có thể bật tính năng sai và sửa mất cấu hình.", "Decision table / state / fault injection", "Consent/runtime dependencies giả lập; không cài native thật."),
    "runtime_failures": ("Thiếu dependency, lỗi runtime hoặc cleanup sai có thể báo thành công giả và ảnh hưởng tài nguyên khác.", "EP lỗi / decision / side effects", "Dependency hệ thống được cô lập hoặc giả lập."),
    "ingestion_risks": ("Retry/token/biên batch có thể ghi trùng, đếm sai hoặc ghi Event trái phép.", "EP / BVA / replay invariant", "ASGI/SQLite limit=3; không thay Newman limit=100."),
    "journal_risks": ("Replay/reopen, quota và corruption có thể mất Event hoặc đổi payload/trạng thái.", "State transition / BVA / fault injection", "SQLite tạm; reopen không phải abrupt crash."),
}


def describe(row, current):
    if current:
        key, layer, title, data, expected, technique, source = row[0], row[2], row[3], row[5], row[7], row[8], row[9]
    else:
        key, layer, title, data, expected, technique, source = row[0], row[3], row[2], row[6], row[8], row[4], row[9]
    source = source or f"TestCases::{key}; dòng thiết kế chưa có source oracle riêng, không tự khẳng định đã thực thi"
    text = " ".join(str(v or "") for v in [key, layer, title, source])
    match = next((v for k, v in GROUPS.items() if k in text), None)
    if not match:
        if "PERF" in text:
            match = ("Cần đo độ trễ/lưu lượng/lỗi sau khi chức năng đạt; workload và ngưỡng phải xác định trước.", "Load / thresholds", "5 VU/30s; chưa phải capacity hoặc soak test.")
        elif "E2E" in text or "SCN-13" in text:
            match = ("Cần phát hiện mất Event giữa polling, journal, HTTP và DB khi API outage/recovery.", "State transition / recovery", "Một kịch bản; số Event không phải số test case; không có native capture.")
        elif "SCN-12" in text:
            match = ("Tách bằng chứng native và hiệu năng khỏi mock để tránh công bố vượt phạm vi.", str(technique), "Native/environment SKIP vẫn chưa được thực thi; xem trạng thái nguồn.")
        else:
            match = ("Kiểm yêu cầu được truy vết bởi case này: " + str(title), str(technique), "Chỉ khẳng định các assertion và dependency thể hiện trong source/evidence.")
    risk, method, limit = match
    selection = f"{method}. Chọn lớp/giá trị của ca: {data}. Mục tiêu: {title}."
    oracle = f"Expected đã thiết kế: {expected}. Đối chiếu assertion tại {source}; không lấy actual để tự đổi expected."
    return [key, "CurrentDesign" if current else "TestCases", layer, risk, selection, oracle, limit, source]


def main():
    roster = json.loads((COURSE / "THANH-VIEN.json").read_text(encoding="utf-8"))
    path = COURSE / "AEGISX-TEST-MANAGEMENT.xlsx"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    backup = LAB / "results" / ("WORKBOOK-BEFORE-ROSTER-" + stamp + ".xlsx")
    backup.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, backup)
    book = load_workbook(path)
    expected_ids = [row[0] for row in list(book["CurrentDesign"].values)[1:]]
    assignment = book["Assignments"]
    if assignment.max_row == 2 and assignment.cell(2, 1).value == "CẦN ĐIỀN":
        assignment.delete_rows(2)
    assignment.cell(1, 7, "MSSV")
    assignment.cell(1, 8, "Technical assignment")
    for person in roster["members"]:
        existing = next((r for r in range(2, assignment.max_row + 1)
                         if assignment.cell(r, 7).value == person["student_id"]
                         or assignment.cell(r, 1).value == person["name"]), None)
        if existing is None:
            assignment.append([person["name"], person["role"], "Chưa xác nhận phần phụ trách kỹ thuật", None, None,
                               "IDENTITY_CONFIRMED; TECHNICAL_ASSIGNMENT_PENDING", person["student_id"],
                               "Không suy diễn người thực thi run lịch sử"])
        else:
            assignment.cell(existing, 1, person["name"])
            assignment.cell(existing, 2, person["role"])
            assignment.cell(existing, 7, person["student_id"])
        if person.get("technical_assignment"):
            target_row = existing or assignment.max_row
            assignment.cell(target_row, 3, person["technical_assignment"])
            assignment.cell(target_row, 8, person["technical_assignment"])
            assignment.cell(target_row, 6, "PLANNED_CLOSEOUT_RESPONSIBILITY; NOT_HISTORICAL_OPERATOR")
    # CaseRationale is a derived sheet. Source sheets, IDs, executions and results are unchanged.
    if "CaseRationale" in book:
        del book["CaseRationale"]
    sheet = book.create_sheet("CaseRationale")
    sheet.append(["Case ID", "Source sheet", "Layer", "Risk / why", "Selection / technique / input", "Oracle / expected", "Limits", "Source"])
    for name in ["TestCases", "CurrentDesign"]:
        for row in list(book[name].values)[1:]:
            sheet.append(describe(row, name == "CurrentDesign"))
    for target in [assignment, sheet]:
        target.freeze_panes = "A2"
        target.auto_filter.ref = target.dimensions
        for cell in target[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="17365D")
        for row in target.iter_rows(min_row=2):
            for cell in row:
                cell.alignment = Alignment(wrap_text=True, vertical="top")
        for letter in ["A", "B", "C"]:
            target.column_dimensions[letter].width = 28
        for letter in ["D", "E", "F", "G", "H"]:
            target.column_dimensions[letter].width = 55
    check = book["DeliveryChecklist"]
    for row in check.iter_rows(min_row=2):
        if "Names/assignments" in str(row[0].value):
            assigned = all(p.get("technical_assignment") for p in roster["members"])
            row[1].value = "IDENTITIES_CONFIRMED; CLOSEOUT_RESPONSIBILITIES_PLANNED" if assigned else "IDENTITY_CONFIRMED; ASSIGNMENT_PENDING"
            row[2].value = roster["assignment_status"]
    book.save(path)
    verified = load_workbook(path)
    assert [row[0] for row in list(verified["CurrentDesign"].values)[1:]] == expected_ids
    assert verified["CaseRationale"].max_row == book["TestCases"].max_row + book["CurrentDesign"].max_row - 1
    assert [verified["Assignments"].cell(r, 7).value for r in [2, 3]] == ["6451071043", "6451071032"]
    summary_path = COURSE / "course-summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["team"] = roster
    summary["limitations"] = [v for v in summary["limitations"] if v != "Team names and assignments must be supplied by the user"]
    pending = "Team identities confirmed; technical assignments and historical run operators are not established"
    if not all(p.get("technical_assignment") for p in roster["members"]) and pending not in summary["limitations"]:
        summary["limitations"].append(pending)
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"workbook_backup": str(backup), "confirmed_members": 2,
                      "rationale_rows": sheet.max_row - 1, "unique_extra_cases": len(expected_ids),
                      "pdf_slides_demo_plan_modified": False}, ensure_ascii=True))


if __name__ == "__main__":
    main()
