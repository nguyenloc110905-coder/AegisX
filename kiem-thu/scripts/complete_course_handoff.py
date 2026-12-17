"""Reconcile current handoff after real downstream and clean-checkout runs.

Preserves execution history and PDF/slides/demo plan. Does not run product tests.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sys
import csv
import xml.etree.ElementTree as ET

from course_coverage_gate import LAB, require_coverage_gate, require_postman_desktop_gate

sys.path.insert(0, str(LAB / "work/course-python"))
from openpyxl import load_workbook

COURSE = LAB / "mon-hoc"


def read(name):
    return json.loads((COURSE / name).read_text(encoding="utf-8"))


def write(name, data):
    (COURSE / name).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main():
    gate = require_coverage_gate()
    desktop = require_postman_desktop_gate(coverage_gate=gate)
    e2e, smoke, load, clean = [read("latest-" + n + ".json") for n in ["e2e", "smoke", "load", "clean-checkout"]]
    assert e2e["status"] == "PASS" and all(e2e["checks"].values())
    assert clean["status"] == "PASS" and clean["checkout_clean"] and clean["verified_candidate_files"] == 495
    assert smoke["exit_code"] == load["exit_code"] == 0 and load["metrics"]["passed"]
    for item in [e2e, smoke, load]:
        assert item["unit_integration_coverage_gate"] == gate["run_id"]
        assert item["candidate_manifest_sha256"] == gate["candidate_manifest_sha256"]
    assert clean["candidate_manifest_sha256"] == gate["candidate_manifest_sha256"]
    assert e2e["postman_desktop_api_run"] == desktop["run_id"]
    assert smoke["utc_end"] < load["utc_start"]
    for phase in ["unit", "full", "extra"]:
        for suite in ["api", "agent", "launcher"]:
            counts = clean["suites"][phase + "-" + suite]
            assert counts["failure"] == counts["error"] == 0
    assert sum(clean["suites"]["unit-" + s]["passed"] for s in ["api", "agent", "launcher"]) == 657
    assert sum(clean["suites"]["full-" + s]["passed"] for s in ["api", "agent", "launcher"]) == 1848
    assert sum(clean["suites"]["full-" + s]["tests"] for s in ["api", "agent", "launcher"]) == 1856
    assert sum(clean["suites"]["full-" + s]["skipped"] for s in ["api", "agent", "launcher"]) == 8
    assert sum(clean["suites"]["extra-" + s]["passed"] for s in ["api", "agent", "launcher"]) == 336
    # Archive successful runs and bootstrap failures; never replace old evidence.
    folders = [LAB / "results" / item["run_id"] for item in [e2e, smoke, load]]
    folders += list((LAB / "results").glob("RUN-CLEAN-CHECKOUT-*"))
    for folder in folders:
        target = LAB / "ho-so/bang-chung" / folder.name
        if target.exists():
            for original in folder.rglob("*"):
                if original.is_file():
                    assert (target / original.relative_to(folder)).read_bytes() == original.read_bytes(), original
        else:
            shutil.copytree(folder, target)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    roster = read("THANH-VIEN.json")
    assignments = [
        "Phụ trách từ đợt chốt: Test Plan/RTM; Unit và Integration API; cổng coverage; rà defect và tích hợp hồ sơ.",
        "Phụ trách từ đợt chốt: Postman Desktop/API; CLI/E2E; k6 smoke/load; kiểm tra checkout sạch và bằng chứng lưu trữ.",
    ]
    for person, assignment in zip(roster["members"], assignments):
        person["technical_assignment"] = assignment
    roster["assignment_status"] = "Phân công cho việc rà soát/bàn giao từ đợt chốt theo yêu cầu hoàn thiện; không xác nhận tác giả/người thao tác run lịch sử."
    write("THANH-VIEN.json", roster)
    path = COURSE / "AEGISX-TEST-MANAGEMENT.xlsx"
    shutil.copyfile(path, LAB / "results" / ("EXCEL-BEFORE-CLOSEOUT-" + stamp + ".xlsx"))
    book = load_workbook(path)
    guide = {"Snapshot": "Đợt chốt 18/12/2026: xem CourseRTM, CourseRuns/CourseExecutions, UnitIntegrationGate và CurrentCoverage; bảng baseline giữ lịch sử.",
             "Status": "Trạng thái hiện tại theo CourseRTM/DeliveryChecklist; NOT_RUN trên dòng thiết kế không tự thành PASS vì suite khác đạt.",
             "Paths": "Lệnh hiện hành: mon-hoc/CHAY-LAI-DOT-HOAN-THIEN.md; RUNBOOK.md giữ lệnh baseline lịch sử.",
             "Coverage": "Cổng Unit/Integration: mỗi package statement và tổng hợp >90%; branch riêng chưa >90%. CurrentCoverage là cổng mới, CoverageHistory là lịch sử."}
    for row in book["Guide"].iter_rows(min_row=2):
        if row[0].value in guide:
            row[1].value = guide[row[0].value]
    for row, person in zip(range(2, 4), roster["members"]):
        for col, value in {1: person["name"], 2: person["role"], 3: person["technical_assignment"],
                           6: "PLANNED_CLOSEOUT_RESPONSIBILITY; NOT_HISTORICAL_OPERATOR", 7: person["student_id"],
                           8: person["technical_assignment"]}.items():
            book["Assignments"].cell(row, col, value)
    # Preserve old CurrentCoverage as an explicitly named historical table.
    if "CoverageHistory" not in book:
        history = book.copy_worksheet(book["CurrentCoverage"])
        history.title = "CoverageHistory"
    sheet = book["CurrentCoverage"]
    sheet.delete_rows(2, sheet.max_row)
    for suite, item in gate["components"].items():
        t = item["totals"]
        sheet.append([suite, t["covered_lines"], t["num_statements"], item["line_percent"],
                      t["covered_branches"], t["num_branches"], item["branch_percent"], True, False,
                      t["percent_covered"], "ho-so/bang-chung/" + gate["run_id"]])
    rtm = {
        "COURSE-01": ("DOCUMENTED", "THANH-VIEN.json; BAN-GIAO.md", "Phân công cho đợt chốt; không gán người thực hiện run lịch sử"),
        "COURSE-02": ("DOCUMENTED", "ho-so/01-KE-HOACH.md; CourseRTM; CHAY-LAI-DOT-HOAN-THIEN.md", "Cổng chuyển tầng đã có bằng chứng thực thi"),
        "COURSE-03": ("DOCUMENTED", "GIAI-THICH-CHON-CASE.md; CurrentDesign; CaseRationale; ho-so/05-HOP-TRANG.md", "EP/BVA/decision/CFG; branch <90% công bố riêng"),
        "COURSE-04-UNIT": ("PASS", clean["run_id"], "657 PASS trên venv mới; không cộng lặp vào regression"),
        "COURSE-04-INT": ("PASS", clean["run_id"], "Full regression 1848 PASS/8 SKIP; bổ sung 336 PASS; DB mới"),
        "COURSE-04-API": ("PASS: POSTMAN DESKTOP AFTER COVERAGE GATE", desktop["run_id"], "Đã chạy HTTP thật; collection/environment export; bằng chứng UI gốc"),
        "COURSE-04-UI": ("PASS: AFTER COVERAGE AND DESKTOP", e2e["run_id"], "CLI/E2E thay UI đã duyệt; online/offline/recovery PASS"),
        "COURSE-04-PERF": ("PASS: AFTER E2E AND SMOKE", load["run_id"], "k6 5 VU/30s; summary/raw metrics/report; không phải capacity test"),
        "COURSE-05": ("PASS: UNIT/INTEGRATION GATE", gate["run_id"], "Mỗi package statement và tổng hợp >90%; branch chưa >90%"),
        "COURSE-06": ("DOCUMENTED", "KET-QUA-CHOT-KY-THUAT.md", "Đánh giá chất lượng, giới hạn, bài học và hướng mở rộng; PDF hoãn riêng"),
        "COURSE-07": ("DOCUMENTED; WORKBOOK_REOPEN_VERIFIED", "Workbook; ho-so/bang-chung/<RunID>; evidence-manifest.json", "Excel là phương án quản lý đã chọn; kiểm lại khả năng mở bằng openpyxl"),
        "COURSE-08": ("DEFERRED_BY_USER", "PDF/slide/demo plan giữ nguyên", "Ngoài phạm vi đợt này; chưa đánh dấu bản nộp cuối"),
    }
    for row in book["CourseRTM"].iter_rows(min_row=2):
        status, evidence, action = rtm[row[0].value]
        row[3].value, row[4].value, row[6].value = action, status, evidence
        if row[0].value in {"COURSE-04-API", "COURSE-04-UI", "COURSE-04-PERF", "COURSE-07"}:
            row[5].value = roster["members"][1]["name"] + " (phụ trách rà soát từ đợt chốt)"
        else:
            row[5].value = roster["members"][0]["name"] + " (phụ trách rà soát từ đợt chốt)"
    checklist = {
        "5 approved test layers": ("PASS", desktop["run_id"] + "; " + e2e["run_id"] + "; " + load["run_id"]),
        "Statement coverage >90%": ("PASS", gate["run_id"]),
        "Coverage.py combined >90%": ("PASS", gate["run_id"]),
        "Excel, PDF, 12-slide deck": ("EXCEL_UPDATED; PDF/SLIDES/DEMO_DEFERRED", "Theo yêu cầu người dùng; không coi PDF/slide là bản nộp cuối"),
        "Names/assignments": ("IDENTITIES_CONFIRMED; CLOSEOUT_RESPONSIBILITIES_PLANNED", "THANH-VIEN.json; không gán lại tác giả run lịch sử"),
        "Downstream execution under new gate": ("PASS: DESKTOP -> E2E -> SMOKE -> LOAD", e2e["run_id"] + "; " + smoke["run_id"] + "; " + load["run_id"]),
        "Clean checkout reproducibility": ("PASS: FRESH CLONE/VENVS/DB; EXISTING WSL HOST", clean["run_id"]),
    }
    check = book["DeliveryChecklist"]
    for key, (status, evidence) in checklist.items():
        row = next((r for r in range(2, check.max_row + 1) if check.cell(r, 1).value == key), check.max_row + 1)
        for col, value in enumerate([key, status, evidence], 1):
            check.cell(row, col, value)
    runs = book["CourseRuns"]
    known = {(r[0], r[2]) for r in list(runs.values)[1:]}
    for item, phase, suite in [(e2e, "e2e", "cli-e2e"), (smoke, "smoke", "k6"), (load, "load", "k6")]:
        if (item["run_id"], suite) not in known:
            runs.append([item["run_id"], phase, suite, item["candidate_manifest_sha256"], item.get("utc_start"), item.get("utc_end"),
                         None, 0, 0, 0, 0, "ho-so/bang-chung/" + item["run_id"]])
    for folder in sorted((LAB / "results").glob("RUN-CLEAN-CHECKOUT-*")):
        item = json.loads((folder / "run.json").read_text())
        if (item["run_id"], "clean-bootstrap") not in known:
            runs.append([item["run_id"], "clean-checkout", "clean-bootstrap", item.get("candidate_manifest_sha256"),
                         item["utc_start"], item["utc_end"], None, None, None, None, item["exit_code"], "ho-so/bang-chung/" + item["run_id"]])
    for suite, counts in clean["suites"].items():
        if (clean["run_id"], suite) not in known:
            runs.append([clean["run_id"], "clean-checkout", suite, clean["candidate_manifest_sha256"], clean["utc_start"], clean["utc_end"],
                         counts["passed"], counts["failure"], counts["skipped"], counts["error"], 0, "ho-so/bang-chung/" + clean["run_id"]])
    inherited = {}
    with (LAB / "ho-so/09-DANH-MUC-1856-CASE.csv").open(encoding="utf-8-sig", newline="") as stream:
        inherited = {r["nodeid"]: r["test_id"] for r in csv.DictReader(stream)}
    executions = book["CourseExecutions"]
    known_exec = {(r[1], r[2], r[3], r[4]) for r in list(executions.values)[1:]}
    for label in clean["suites"]:
        phase, suite = label.split("-", 1)
        junit = LAB / "ho-so/bang-chung" / clean["run_id"] / (label + "-junit.xml")
        for case in ET.parse(junit).getroot().iter("testcase"):
            props = {v.get("name"): v.get("value") for v in case.iter("property")}
            project = {"api": "apps/api", "agent": "apps/agent", "launcher": "tools/launcher"}[suite]
            selector = project + "/" + case.get("classname", "").replace(".", "/") + ".py::" + case.get("name", "")
            case_id = props.get("case_id") or inherited.get(selector) or selector
            key = (clean["run_id"], "clean-" + phase, suite, selector)
            if key not in known_exec:
                skip = case.find("skipped")
                executions.append([case_id, clean["run_id"], "clean-" + phase, suite, selector,
                                   "SKIP" if skip is not None else "PASS",
                                   skip.get("message") if skip is not None else "Assertions passed in fresh venv",
                                   float(case.get("time", "0")), junit.relative_to(LAB).as_posix()])
                known_exec.add(key)
    for case, item in [("COURSE-E2E-01", e2e), ("COURSE-PERF-01", load)]:
        for row in book["TestCases"].iter_rows(min_row=2):
            if row[0].value == case:
                row[10].value = "PASS"
                row[12].value = "ho-so/bang-chung/" + item["run_id"] + "/run.json"
        executions = book["CourseExecutions"]
        if (case, item["run_id"]) not in {(r[0], r[1]) for r in list(executions.values)[1:]}:
            executions.append([case, item["run_id"], "e2e" if case.endswith("E2E-01") else "load", "system", case,
                               "PASS", json.dumps(item.get("checks", item.get("metrics")), ensure_ascii=False), None,
                               "ho-so/bang-chung/" + item["run_id"] + "/run.json"])
    for name in ["Guide", "Assignments", "CurrentCoverage", "CourseRTM", "DeliveryChecklist", "CourseRuns", "CourseExecutions"]:
        book[name].auto_filter.ref = book[name].dimensions
        book[name].freeze_panes = "A2"
    book.save(path)
    reopened = load_workbook(path, read_only=True)
    assert reopened["CurrentDesign"].max_row == 337
    summary = read("course-summary.json")
    summary.setdefault("historical_runs", dict(summary["runs"]))
    summary["updated_local"] = datetime.now(timezone.utc).astimezone().isoformat()
    summary["coverage"] = gate["components"]
    summary["performance"] = load["metrics"]
    summary["clean_checkout"] = clean
    summary["team"] = roster
    summary["functional_manifest_sha256"] = gate["candidate_manifest_sha256"]
    summary["runs"].update(full=clean["run_id"], e2e=e2e["run_id"], performance=load["run_id"], coverage=gate["run_id"], smoke=smoke["run_id"])
    summary["unit_integration_gate"]["downstream_under_new_gate"] = "PASS: POSTMAN_DESKTOP -> CLI_E2E -> K6_SMOKE -> K6_LOAD"
    summary["limitations"] = [v for v in summary["limitations"] if not v.startswith("Team identities")]
    for limit in ["Fresh checkout/venvs/cache/DB verified on existing WSL host; not a fresh OS installation",
                  "Closeout responsibilities are planned; historical human operators are not established",
                  "PDF, slides and demo plan deferred by user; not submission-final"]:
        if limit not in summary["limitations"]:
            summary["limitations"].append(limit)
    write("course-summary.json", summary)
    write("latest-closeout.json", {"updated_utc": datetime.now(timezone.utc).isoformat(), "status": "PASS_WITH_DECLARED_SCOPE",
                                  "coverage_run": gate["run_id"], "desktop_run": desktop["run_id"], "e2e_run": e2e["run_id"],
                                  "smoke_run": smoke["run_id"], "load_run": load["run_id"], "clean_checkout_run": clean["run_id"],
                                  "workbook_sheets": len(reopened.sheetnames), "pdf_slides_demo_modified": False})
    readiness = read("candidate/release-readiness.json")
    archive = COURSE / "candidate" / readiness["archive"]
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == readiness["archive_sha256"]
    readiness.setdefault("static_packaging_status", readiness["status"])
    readiness["status"] = "RC1_CLEAN_CHECKOUT_VALIDATED_EXISTING_WSL_HOST"
    readiness["verification_note"] = "Original static packaging checks and ZIP retained; functional reproducibility now verified from a fresh clone/cache/three venvs/test DB on existing WSL host, not a new OS"
    readiness["clean_checkout_run"] = clean["run_id"]
    readiness["clean_checkout_evidence"] = "../../ho-so/bang-chung/" + clean["run_id"] + "/run.json"
    readiness["current_acceptance"] = "../latest-closeout.json"
    readiness["remaining"] = ["PDF/slides/demo plan deferred by user; not submission-final",
                              "Branch coverage below 90%; native/environment SKIPs outside executed scope",
                              "When moving to another OS or machine, rerun the documented gates in order"]
    write("candidate/release-readiness.json", readiness)
    coverage_rows = "\n".join(f"| {name} | {v['line_percent']:.2f}% | {v['branch_percent']:.2f}% | {v['totals']['percent_covered']:.2f}% | PASS |"
                              for name, v in gate["components"].items())
    m = load["metrics"]
    note = f"""# Bàn giao kiểm thử học phần

Cập nhật sau đợt chốt kỹ thuật ngày 18/12/2026. Đã hoàn tất **chạy lại CLI/E2E → k6 smoke → k6 load sau coverage/Postman Desktop**, **xác minh checkout sạch với venv/cache/DB mới**, và **đồng bộ Excel/RTM/checklist/phân công phụ trách từ đợt chốt**. PDF, slide và demo plan giữ nguyên theo yêu cầu; chưa coi là bản nộp cuối.

## Kết quả hiện tại

| Hạng mục | Kết quả | Bằng chứng |
|---|---|---|
| Unit | 657 PASS; tập con của full regression, không cộng lặp | `{clean['run_id']}` |
| Full regression có Integration PostgreSQL | 1.848 PASS / 8 SKIP / 0 FAIL hoặc ERROR | Cùng run clean checkout |
| Test bổ sung/độc lập | 336 PASS, gồm 19 độc lập + 317 bổ sung | Cùng run clean checkout |
| Tổng pytest duy nhất | **2.192 = 2.184 PASS + 8 SKIP** | JUnit lưu riêng từng phase/package |
| API | **Postman Desktop 12.40.3: 10 request, 19/19 assertion PASS** | `{desktop['run_id']}` |
| CLI/E2E đã duyệt thay UI | PASS; 8 event giữ lúc offline; {e2e['acknowledged']} ACK đều có UUID trong PostgreSQL; checksum hợp lệ | `{e2e['run_id']}` |
| k6 smoke | PASS, 1 VU/10s | `{smoke['run_id']}` |
| k6 load | PASS, 5 VU/30s; p95 **{m['p95_ms']:.2f} ms**, **{m['ingestion_requests_per_second']:.2f} request/s**, HTTP Error **{m['http_error_percent']}%** | `{load['run_id']}` |

Newman lịch sử cũng có 10 request/19 assertion PASS; giữ riêng, không dùng thay Postman Desktop. Kết quả HTTP 401/422 ở case âm là expected PASS. Native run-results JSON của Desktop bị giới hạn gói; collection/environment đã export, ảnh/văn bản UI gốc và CSV/JSON/JUnit chuyển đổi được ghi rõ định dạng tại [POSTMAN-DESKTOP.md](POSTMAN-DESKTOP.md).

## Coverage trước API

Cổng `{gate['run_id']}` chỉ dùng Unit/full regression/component trên cùng candidate v2; không dùng Newman, E2E hoặc k6 để bù độ phủ. Statement và coverage.py tổng hợp phải **>90% ở từng package**; đúng 90% chưa đạt.

| Package Python | Statement | Nhánh riêng | Tổng hợp | Cổng |
|---|---:|---:|---:|---|
{coverage_rows}

Phạm vi đủ ba Python `src`; không thêm exclusions để nâng số. **Nhánh riêng chưa >90%**. 8 SKIP/native không được tính PASS; không tuyên bố Rust/eBPF/native đã được đo kiểm. Lượt checkout sạch kiểm lại chức năng, không phải phép đo coverage mới và không thay cổng đã dùng trước API.

## Phiên bản và khả năng tái tạo

Kết quả thuộc **candidate có patch**, không phải main sản phẩm nguyên trạng. Base `fc2c43f98ed027cc354e995fa9657bedc85e0652`, manifest v2 `{gate['candidate_manifest_sha256']}`; 495 file được đối chiếu trước/sau thực thi. [ZIP RC1](candidate/AEGISX-CANDIDATE-RC1.zip) chỉ có source candidate/manifest/patch; phải bàn giao cả repo chứa `kiem-thu` để có test bổ sung và runner.

Checkout mới từ commit `{clean['checkout_commit']}`; ba venv không symlink, cache rỗng, dependency frozen, DB rỗng riêng. Đã chạy Unit → full regression → extra thành công. Đây là **checkout/môi trường Python sạch trên WSL hiện có**, chưa phải cài hệ điều hành mới hoặc kiểm chứng trên máy vật lý thứ hai. Hai lỗi bootstrap Git ownership ban đầu được giữ log, không coi là lỗi sản phẩm.

## Thành viên và phụ trách từ đợt chốt

- **Nguyễn Lộc — 6451071043 — Nhóm trưởng:** Test Plan/RTM, Unit/Integration API, coverage, rà defect và tích hợp hồ sơ.
- **Nguyễn Vương Khang — 6451071032 — Thành viên:** Postman/API, CLI/E2E, k6, xác minh checkout sạch và bằng chứng.

Đây là phân công rà soát/bàn giao từ đợt này, không xác nhận người đã thao tác các run lịch sử. Chi tiết ở [THANH-VIEN.json](THANH-VIEN.json) và sheet `Assignments`.

## Mở file và lưu trữ

| Mục đích | Nơi lưu |
|---|---|
| Quản lý test, truy vết, kết quả | [Excel {len(reopened.sheetnames)} sheet](AEGISX-TEST-MANAGEMENT.xlsx) |
| Giải thích EP/BVA/decision/CFG và oracle | [GIAI-THICH-CHON-CASE.md](GIAI-THICH-CHON-CASE.md), `CaseRationale`, `CurrentDesign` |
| Thực thi lại theo tầng / checkout mới | [CHAY-LAI-DOT-HOAN-THIEN.md](CHAY-LAI-DOT-HOAN-THIEN.md) |
| Tổng kết chất lượng/giới hạn/bài học | [KET-QUA-CHOT-KY-THUAT.md](KET-QUA-CHOT-KY-THUAT.md) |
| Số liệu máy đọc | [Tổng hợp](course-summary.json), [cổng coverage](latest-unit-integration-coverage.json), [chốt kỹ thuật](latest-closeout.json) |
| Log, JUnit, raw metrics, report, ảnh | `ho-so/bang-chung/<RunID>/` |

Excel: `CurrentCoverage` và `UnitIntegrationGate` dùng cổng mới; `CoverageHistory` giữ bảng tổng hợp cũ. `CourseRuns`/`CourseExecutions` giữ cả lịch sử và lần xác minh mới; `CurrentDefects` là disposition hiện tại, `Defects` giữ phát hiện gốc. 384 dòng `CaseRationale` có overlap, không phải 384 case thêm. Số event E2E không phải số case.

Chỉ đưa artifact đã rà soát vào hồ sơ; URL DB, token runtime, venv/cache nằm ở vùng ignored. Seal SHA-256 tạo sau mọi chỉnh sửa. Phần kỹ thuật trong phạm vi trên đã có bằng chứng; PDF/slide/demo và diễn tập vẫn hoãn riêng.
"""
    (COURSE / "BAN-GIAO.md").write_text(note, encoding="utf-8")
    conclusion = f"""# Kết quả chốt kỹ thuật — 18/12/2026

Ba việc kỹ thuật đã hoàn tất trong phạm vi công bố ở [BAN-GIAO.md](BAN-GIAO.md). Mã sản phẩm/test gốc giữ nguyên; bản chạy là candidate v2 có patch, nhận diện bằng manifest SHA-256 `{gate['candidate_manifest_sha256']}`.

## Bằng chứng thực thi

1. Coverage Unit/Integration: `{gate['run_id']}`, cả ba package statement và tổng hợp >90%.
2. API Desktop: `{desktop['run_id']}`, 10 request/19 assertion PASS; collection và environment đã export.
3. CLI/E2E: `{e2e['run_id']}`, 8 event offline được giữ; {e2e['acknowledged']} event ACK đều có ở PostgreSQL, một device, checksum hợp lệ.
4. Smoke: `{smoke['run_id']}`, PASS trước load.
5. Load: `{load['run_id']}`, 5 VU/30s, batch=1, think time 0,2s; p95 {m['p95_ms']:.2f} ms, {m['ingestion_requests_per_second']:.2f} request/s, HTTP Error {m['http_error_percent']}%; cả ba threshold PASS.
6. Checkout sạch: `{clean['run_id']}`, commit `{clean['checkout_commit']}`, 495 hash candidate khớp trước/sau, cache rỗng, ba venv mới, DB mới; Unit 657 PASS → full 1848 PASS/8 SKIP → extra 336 PASS.

Unit nằm trong full suite; tổng pytest duy nhất 2184 PASS/8 SKIP. Các case được parameter hóa không đồng nghĩa các kỹ thuật thiết kế đã được review thủ công toàn bộ. JUnit/log cho mỗi phase và package được lưu cùng RunID, bao gồm lý do từng SKIP.

## Đánh giá chất lượng và giới hạn

Trong phạm vi Python và workload đã kiểm, candidate vượt cổng độ phủ, không còn FAIL/ERROR trong các suite vừa chạy; chuỗi polling → journal → HTTP → PostgreSQL giữ được event qua outage/recovery. Kiểm duplicate dùng invariant `accepted + duplicates = số phần tử request hợp lệ`, kiểm cả DB và response, không chỉ mã 202. Severity oracle theo policy hiện hành; lỗi fixture await quan hệ ORM được sửa trong candidate mà giữ assertion nghiệp vụ.

Nhánh riêng API/agent/launcher là 84,62% / 81,72% / 86,73%, chưa đạt 90%. Rust/eBPF/native ngoài phạm vi; 8 SKIP không phải PASS. Threshold p95<500ms, HTTP/business error<1% là ngưỡng nhóm đề xuất trước chạy, không phải SLO giảng viên hoặc sản phẩm. Bài tải 30s không chứng minh công suất tối đa hay độ ổn định dài hạn. Các container khác cùng host vẫn tồn tại nên kết quả hiệu năng chỉ đại diện môi trường ghi trong run.

Checkout/venv/cache/DB mới đã được kiểm trên hệ điều hành WSL hiện có, chưa phải cài OS mới hay chạy trên máy thứ hai. Candidate patch chưa áp vào source sản phẩm main; clone main rồi chạy pytest nguyên trạng không tương đương quy trình tái tạo candidate. ZIP RC1 không chứa supplemental tests, phải giữ toàn bộ repo/kiem-thu. Không gán các run tự động cho thành viên đã tự thao tác tay.

## Bài học và hướng mở rộng

- Chốt oracle/hợp đồng trước khi sửa expected; tách lỗi sản phẩm, oracle, fixture và môi trường, giữ run FAIL trước retest.
- Dùng DB rỗng theo run để tránh dữ liệu cũ làm sai fixture migration; dependency frozen và venv mới giúp phát hiện phụ thuộc ngầm vào máy cũ.
- Gate coverage trước API và Desktop trước E2E/performance ngăn lấy bằng chứng cũ hoặc tầng sau bù thiếu cổng. Ghi riêng statement, branch và tổng hợp.
- Đợt sau ưu tiên các nhánh chưa phủ có rủi ro cao, môi trường native được cô lập, soak/stress và xác minh trên máy thứ hai. Chỉ bổ sung các phép thử đó khi có phạm vi/ngưỡng rõ.

## Hồ sơ và việc hoãn

Excel hiện tại có {len(reopened.sheetnames)} sheet, RTM không còn các trạng thái cũ “chưa chạy HTTP/chưa chạy tải”. Hai lỗi bootstrap clone vì Git ownership được giữ trong CourseRuns và thư mục bằng chứng; xử lý bằng ngoại lệ chỉ cho đúng repository trong tiến trình upload-pack, không đổi cấu hình Git toàn cục. Phân công phụ trách rà soát/bàn giao từ đợt chốt được ghi trong `THANH-VIEN.json` và `Assignments`, không phải xác nhận người thực hiện quá khứ.

PDF, slide, demo plan và diễn tập ngoài phạm vi theo yêu cầu trước. Chưa tuyên bố toàn bộ gói nộp cuối đã hoàn thiện. Hướng dẫn lặp lại ở [CHAY-LAI-DOT-HOAN-THIEN.md](CHAY-LAI-DOT-HOAN-THIEN.md).
"""
    (COURSE / "KET-QUA-CHOT-KY-THUAT.md").write_text(conclusion, encoding="utf-8")
    seal = COURSE / "evidence-manifest.json"
    previous = LAB / "baseline" / ("course-evidence-manifest-before-closeout-" + stamp + ".json")
    shutil.copyfile(seal, previous)
    files = [p for p in COURSE.rglob("*") if p.is_file() and p != seal]
    files += [p for p in (LAB / "scripts").glob("*") if p.is_file() and p.suffix in {".py", ".ps1"}]
    files += [LAB / "README.md"]
    entries = []
    for file in sorted(files):
        assert not file.is_symlink()
        entries.append({"path": file.relative_to(LAB).as_posix(), "bytes": file.stat().st_size,
                        "sha256": hashlib.sha256(file.read_bytes()).hexdigest()})
    write("evidence-manifest.json", {"created_utc": datetime.now(timezone.utc).isoformat(), "algorithm": "sha256",
                                    "scope": "Current course artifacts, runner scripts and testing README; raw execution evidence sealed separately under ho-so",
                                    "previous_seal": previous.relative_to(LAB).as_posix(), "files": entries})
    print("Reconciled current handoff; sheets:", len(reopened.sheetnames))


if __name__ == "__main__":
    main()
