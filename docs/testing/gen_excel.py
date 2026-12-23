"""Sinh 3 file Excel kiểm thử AegisX từ dữ liệu THẬT đã đo.

- Test viewpoint.xlsx  : quan điểm kiểm thử (UI-CLI / Validate / Function) theo chức năng
- Testcase API.xlsx    : ca kiểm thử API, cột Actual/Status lấy từ lần chạy Newman thật
- Testcase Chuc nang.xlsx : ca kiểm thử engine luật/chấm điểm, Actual/Status từ engine thật

Chạy: python docs/testing/gen_excel.py
"""
from __future__ import annotations

import json
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
OUT = HERE / "excel"
OUT.mkdir(exist_ok=True)

HEAD_FILL = PatternFill("solid", fgColor="1F3864")
HEAD_FONT = Font(color="FFFFFF", bold=True, size=11)
PASS_FILL = PatternFill("solid", fgColor="C6EFCE")
PASS_FONT = Font(color="006100", bold=True)
FAIL_FILL = PatternFill("solid", fgColor="FFC7CE")
FAIL_FONT = Font(color="9C0006", bold=True)
THIN = Side(style="thin", color="BFBFBF")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
WRAP = Alignment(vertical="top", wrap_text=True)
CENTER = Alignment(vertical="center", horizontal="center", wrap_text=True)


def _style_sheet(ws, headers, widths):
    for c, (h, w) in enumerate(zip(headers, widths), 1):
        cell = ws.cell(row=1, column=c, value=h)
        cell.fill = HEAD_FILL
        cell.font = HEAD_FONT
        cell.alignment = CENTER
        cell.border = BORDER
        ws.column_dimensions[get_column_letter(c)].width = w
    ws.row_dimensions[1].height = 28
    ws.freeze_panes = "A2"


def _write_rows(ws, rows, status_col=None):
    for r, row in enumerate(rows, 2):
        for c, val in enumerate(row, 1):
            cell = ws.cell(row=r, column=c, value=val)
            cell.alignment = WRAP
            cell.border = BORDER
            if status_col and c == status_col:
                cell.alignment = CENTER
                if str(val).upper() == "PASS":
                    cell.fill, cell.font = PASS_FILL, PASS_FONT
                elif str(val).upper() == "FAIL":
                    cell.fill, cell.font = FAIL_FILL, FAIL_FONT


# ---------------------------------------------------------------------------
# 1. Test viewpoint
# ---------------------------------------------------------------------------
def build_viewpoint():
    wb = Workbook()
    ws = wb.active
    ws.title = "Test viewpoint"
    headers = ["No.", "Chức năng (mã)", "Đối tượng test: Mục lớn",
               "Mục trung", "Mục nhỏ", "Loại (UI-CLI/Validate/Function)", "Mục xác nhận"]
    widths = [6, 26, 24, 24, 34, 22, 40]
    _style_sheet(ws, headers, widths)
    rows = [
        [1, "FN_001 Engine chấm điểm", "Ánh xạ điểm→mức", "Giá trị biên",
         "score = 9/10/29/30/59/60/79/80", "Validate",
         "Đúng mức informational/low/medium/high/critical tại từng biên"],
        [2, "FN_001 Engine chấm điểm", "Ánh xạ điểm→mức", "Biên miền",
         "score = -1 / 0 / 100 / 101", "Validate",
         "Ngoài 0..100 → ValueError; trong miền → đúng mức"],
        [3, "FN_001 Engine chấm điểm", "Ánh xạ điểm→mức", "Kiểu dữ liệu",
         "score = True (bool) / 59.9 (float)", "Validate",
         "Từ chối kiểu không phải int → ValueError"],
        [4, "FN_002 Tổ hợp rủi ro", "Chính sách cộng điểm", "Bảng quyết định",
         "1 chiều / 2 chiều / cùng chiều / rule lạ", "Function",
         "max theo chiều; +10 khi ≥2 chiều độc lập & mạnh nhất≥80; trần 100"],
        [5, "FN_003 Nhận dạng argv", "Phân vùng tương đương", "Vùng độc",
         "reverse shell bash/nc/python/curl|sh, tamper", "Function",
         "Khớp đúng luật tương ứng (BASH/NETCAT/PYTHON/DOWNLOAD/TAMPER)"],
        [6, "FN_003 Nhận dạng argv", "Phân vùng tương đương", "Vùng lành",
         "lệnh thường, chuỗi gần giống nhưng không redirect", "Function",
         "Không luật nào khớp (0 báo nhầm)"],
        [7, "FN_004 API /devices/register", "Đăng ký thiết bị", "Luồng chuẩn",
         "payload hợp lệ", "Function", "201 Created + trả token + device.id"],
        [8, "FN_005 API /telemetry/events", "Nhận telemetry", "Xác thực",
         "token hợp lệ / sai / thiếu", "Validate",
         "202 khi token đúng; 401 khi token sai hoặc thiếu"],
        [9, "FN_005 API /telemetry/events", "Nhận telemetry", "Ràng buộc dữ liệu",
         "pid âm; lô > 100 sự kiện", "Validate", "422 Unprocessable"],
        [10, "FN_006 Health check", "Trạng thái dịch vụ", "Liveness/Readiness",
         "GET /health/live, /health/ready", "Function",
         "200 OK; status=ok / status=ready"],
    ]
    _write_rows(ws, rows)
    wb.save(OUT / "Test viewpoint.xlsx")
    return len(rows)


# ---------------------------------------------------------------------------
# 2. Testcase API (từ Newman)
# ---------------------------------------------------------------------------
def build_api():
    newman = json.loads((DATA / "newman-run.json").read_text())
    execs = newman["run"]["executions"]
    # Map tên request -> (status code thật, assertion pass/fail)
    results = {}
    for ex in execs:
        name = ex["item"]["name"]
        code = ex.get("response", {}).get("code")
        assertions = ex.get("assertions", [])
        failed = sum(1 for a in assertions if a.get("error"))
        results[name] = (code, len(assertions), failed)

    wb = Workbook()
    ws = wb.active
    ws.title = "Testcase API"
    headers = ["ID", "Main Category", "Sub Category", "Type", "Pre Conditions",
               "Test Descriptions", "Steps", "Expected Result",
               "Actual Result", "Status"]
    widths = [12, 20, 18, 12, 22, 30, 34, 22, 22, 10]
    _style_sheet(ws, headers, widths)

    spec = [
        ("TC-API-01", "Health", "Liveness", "Function", "API đang chạy",
         "GET /health/live", "Gửi GET /health/live",
         "200, status=ok", "TC-API-01 Health live → 200"),
        ("TC-API-02", "Health", "Readiness", "Function", "API+DB đang chạy",
         "GET /health/ready", "Gửi GET /health/ready",
         "200, status=ready", "TC-API-02 Health ready → 200"),
        ("TC-API-03", "Devices", "Đăng ký", "Function", "API đang chạy",
         "Đăng ký thiết bị hợp lệ", "POST /api/v1/devices/register + payload hợp lệ",
         "201 Created + token", "TC-API-03 Đăng ký thiết bị → 201 + token"),
        ("TC-API-04", "Telemetry", "Luồng chuẩn", "Function", "Đã có token",
         "Nhận 1 sự kiện hợp lệ", "POST /telemetry/events + Bearer token hợp lệ",
         "202 Accepted", "TC-API-04 Nhận telemetry hợp lệ → 202"),
        ("TC-API-05", "Telemetry", "Xác thực", "Validate", "API đang chạy",
         "Token sai", "POST /telemetry/events + Bearer token sai",
         "401 Unauthorized", "TC-API-05 Token sai → 401"),
        ("TC-API-06", "Telemetry", "Xác thực", "Validate", "API đang chạy",
         "Thiếu Authorization", "POST /telemetry/events không có header Authorization",
         "401 Unauthorized", "TC-API-06 Thiếu Authorization → 401"),
        ("TC-API-07", "Telemetry", "Ràng buộc", "Validate", "Đã có token",
         "pid âm (-5)", "POST /telemetry/events + data.pid = -5",
         "422 Unprocessable", "TC-API-07 Payload sai (pid âm) → 422"),
        ("TC-API-08", "Telemetry", "Ràng buộc", "Validate", "Đã có token",
         "Lô 101 sự kiện (>100)", "POST /telemetry/events + 101 sự kiện",
         "422 Unprocessable", "TC-API-08 Vượt giới hạn lô (>100 sự kiện) → 422"),
    ]
    rows = []
    passed = 0
    for tcid, main, sub, typ, pre, desc, steps, expected, name in spec:
        code, n_assert, failed = results.get(name, (None, 0, 1))
        status = "PASS" if (failed == 0 and n_assert > 0) else "FAIL"
        passed += status == "PASS"
        actual = f"HTTP {code} ({n_assert} assertion, {failed} fail)"
        rows.append([tcid, main, sub, typ, pre, desc, steps, expected, actual, status])
    _write_rows(ws, rows, status_col=10)
    wb.save(OUT / "Testcase API.xlsx")
    return len(rows), passed


# ---------------------------------------------------------------------------
# 3. Testcase Chức năng (engine)
# ---------------------------------------------------------------------------
def build_function():
    td = json.loads((DATA / "engine-testcases.json").read_text())
    wb = Workbook()

    # Sheet A — BVA severity
    ws = wb.active
    ws.title = "BVA-Severity"
    headers = ["ID", "Kỹ thuật", "Đầu vào (score)", "Kỳ vọng (mức)",
               "Thực tế", "Status"]
    widths = [12, 22, 18, 18, 18, 10]
    _style_sheet(ws, headers, widths)
    rows = [[r["id"], "Giá trị biên (BVA)", r["input"], r["expected"],
             r["actual"], r["status"]] for r in td["bva_severity"]]
    _write_rows(ws, rows, status_col=6)

    # Sheet B — Decision table risk
    ws2 = wb.create_sheet("DecisionTable-Risk")
    headers2 = ["ID", "Kỹ thuật", "Điều kiện (mô tả)", "Kỳ vọng (điểm)",
                "Thực tế", "Status"]
    widths2 = [12, 20, 52, 16, 12, 10]
    _style_sheet(ws2, headers2, widths2)
    rows2 = [[r["id"], "Bảng quyết định", r["desc"], r["expected"],
              r["actual"], r["status"]] for r in td["decision_table_risk"]]
    _write_rows(ws2, rows2, status_col=6)

    # Sheet C — Equivalence partitioning
    ws3 = wb.create_sheet("Equivalence-Rules")
    headers3 = ["ID", "Kỹ thuật", "Vùng", "Mô tả đầu vào (argv)",
                "Kỳ vọng", "Thực tế", "Status"]
    widths3 = [12, 20, 12, 40, 28, 28, 10]
    _style_sheet(ws3, headers3, widths3)
    rows3 = [[r["id"], "Phân vùng tương đương", r["partition"], r["desc"],
              r["expected"], r["actual"], r["status"]] for r in td["equivalence_rules"]]
    _write_rows(ws3, rows3, status_col=7)

    wb.save(OUT / "Testcase Chuc nang.xlsx")
    total = len(rows) + len(rows2) + len(rows3)
    passed = sum(1 for g in (rows, rows2, rows3) for x in g if x[-1] == "PASS")
    return total, passed


if __name__ == "__main__":
    vp = build_viewpoint()
    api_t, api_p = build_api()
    fn_t, fn_p = build_function()
    print(f"Test viewpoint.xlsx       : {vp} dòng quan điểm")
    print(f"Testcase API.xlsx         : {api_t} ca, PASS {api_p}/{api_t}")
    print(f"Testcase Chuc nang.xlsx   : {fn_t} ca, PASS {fn_p}/{fn_t}")
