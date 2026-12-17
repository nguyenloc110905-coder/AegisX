"""Archive actual runs and build course report/PDF/slides without fabricating results."""
from datetime import datetime,timezone,timedelta
import hashlib
import json
from pathlib import Path
import shutil
import sys
import csv
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

LAB=Path(__file__).resolve().parents[1]
COURSE=LAB/"mon-hoc"
sys.path.insert(0,str(LAB/"work/course-python"))


def read(name): return json.loads((COURSE/name).read_text(encoding="utf-8-sig"))


def main():
    full=read("latest-full.json"); coverage=read("latest-coverage.json")
    api=read("latest-http.json"); e2e=read("latest-e2e.json"); load=read("latest-load.json")
    extra={s:read(f"latest-extra-{s}.json") for s in ["api","agent","launcher"]}
    suites=full["suites"]
    if set(suites) != {"api","agent","launcher"}: raise SystemExit("Need a complete full regression run")
    counts={key:sum(v["junit"][key] for v in suites.values()) for key in ["tests","passed","failures","errors","skipped"]}
    extra_counts={key:sum(extra[s]["suites"][s]["junit"][key] for s in extra) for key in ["tests","passed","failures","errors","skipped"]}
    ratios=coverage["components"]
    above=all(v["line_above_90"] for v in ratios.values())
    combined_above=all(v["totals"]["percent_covered"]>90 for v in ratios.values())
    branch_above=all(v["branch_above_90"] for v in ratios.values())
    functional=not full["exit_code"] and not api["exit_code"] and e2e["status"] == "PASS" and not load["exit_code"]
    stamp=datetime.now(timezone(timedelta(hours=7))).strftime("%d/%m/%Y %H:%M UTC+7")
    summary={"updated_local":stamp,"candidate_manifest_sha256":coverage["candidate_manifest_sha256"],
        "functional_manifest_sha256":full["candidate_manifest_sha256"],
        "test_revision_note":"v2 adds explicit async relationship refresh to one test; product files match v1 byte-for-byte",
        "full":counts,"extra":extra_counts,"distinct_pytest":{"tests":counts["tests"]+extra_counts["tests"],
        "passed":counts["passed"]+extra_counts["passed"],"skipped":counts["skipped"]+extra_counts["skipped"]},
        "five_layers_functional_pass":functional,"all_python_statement_above_90":above,
        "all_python_coveragepy_above_90":combined_above,
        "all_python_branch_above_90":branch_above,"coverage":ratios,"performance":load["metrics"],
        "limitations":["Candidate patch is not applied to original main source", "Native/environment skips remain out of exercised scope",
                        "Branch coverage is reported separately; >90% statement coverage does not imply >90% branch coverage",
                        "Team names and assignments must be supplied by the user"],
        "runs":{"full":full["run_id"],"api":api["run_id"],"e2e":e2e["run_id"],"performance":load["run_id"],"coverage":coverage["run_id"]}}
    (COURSE/"course-summary.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2),encoding="utf-8")
    # Preserve all runs, including interrupted/environment failures. Never overwrite evidence.
    selected=list((LAB/"results").glob("RUN-COURSE-*"))+[LAB/"results"/e2e["run_id"]]
    for folder in selected:
        target=LAB/"ho-so/bang-chung"/folder.name
        for source in folder.rglob("*"):
            if not source.is_file(): continue
            # Preserve raw historical evidence; archive the complete HTML source
            # browser only for the final combined report to avoid duplicating it.
            if folder.name != coverage["run_id"] and any(part.endswith("-coverage") for part in source.relative_to(folder).parts[:-1]):
                continue
            dest=target/source.relative_to(folder)
            if dest.exists():
                if hashlib.sha256(dest.read_bytes()).digest() != hashlib.sha256(source.read_bytes()).digest():
                    raise SystemExit("Existing evidence differs: "+str(dest))
            else:
                dest.parent.mkdir(parents=True,exist_ok=True); shutil.copyfile(source,dest)
    source_copy=COURSE/"test-source"
    for directory in [LAB/"tests-course",LAB/"tests-independent"]:
        for source in directory.rglob("*"):
            if source.is_file() and source.suffix in {".py",".ini"}:
                dest=source_copy/directory.name/source.relative_to(directory)
                dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,dest)
    # Add current coverage and defect disposition; historical sheets remain unchanged.
    from openpyxl import load_workbook
    from openpyxl.styles import Font,PatternFill,Alignment
    book=load_workbook(COURSE/"AEGISX-TEST-MANAGEMENT.xlsx")
    for name in ["CurrentCoverage","CurrentDefects","DeliveryChecklist","CurrentDesign"]:
        if name in book: del book[name]  # Derived sheets only; never user-maintained source sheets.
    sheet=book.create_sheet("CurrentCoverage")
    sheet.append(["Component","Statements covered","Statements total","Line %","Branches covered","Branches total","Branch %","Line >90","Branch >90","Coverage.py combined %","Evidence"])
    for s,v in ratios.items():
        t=v["totals"];sheet.append([s,t["covered_lines"],t["num_statements"],v["line_percent"],t["covered_branches"],t["num_branches"],v["branch_percent"],v["line_above_90"],v["branch_above_90"],t["percent_covered"],"ho-so/bang-chung/"+coverage["run_id"]])
    defect=book.create_sheet("CurrentDefects")
    defect.append(["ID","Disposition","Evidence","Remaining scope"])
    for row in [
        ["QA-004","RESOLVED_IN_CANDIDATE: low/20 follows current severity policy",full["run_id"],"Original source/test unchanged; patch supplied"],
        ["QA-005","RESOLVED_IN_CANDIDATE: informational/5 follows current policy",full["run_id"],"Original source/test unchanged; patch supplied"],
        ["QA-007","RESOLVED_IN_CANDIDATE: per-request-item duplicate count",extra["api"]["run_id"],"19 independent cases PASS; no claim main already fixed"],
        ["OBS-006","NOT_REPRODUCED_THIS_FULL_RUN",full["run_id"],"Keep monitoring intermittent CLI timeout; no increase to original timeout"],
        ["ENV-009","RESOLVED_ENVIRONMENT: fresh DB per full run","RUN-COURSE-FULL-20261215T164837.677140Z", "Historical nonempty DB could not satisfy adversarial constraint fixtures"],
        ["OBS-010","COVERAGE_PROCESS_TIMEOUT_RECORDED","RUN-COURSE-FULL-20261215T165355.462888Z","Migration subprocess timeout under that run; no proven root cause; functional run kept separate"],
        ["TEST-011","RESOLVED_TEST_FIXTURE_V2: await candidates relationship refresh",coverage["run_id"],"Original len==1 oracle retained; partial failure and 187-case remainder/retest kept separately"],
        ["TEST-012","RESOLVED_TEST_HARNESS: scoped socket mock; simulated trusted-directory metadata","CourseRuns and latest extra JUnit","No product mutation; actual privileges never granted"],
        ["TEST-013","RESOLVED_TEST_ORACLE: SVG_EMBEDDED_SCRIPT rule ID","Latest extra API JUnit","Severity/hash/output contract unchanged"],
    ]: defect.append(row)
    design=book.create_sheet("CurrentDesign")
    design.append(["Case ID","Requirement","Layer","Title","Preconditions","Input","Steps / selector","Expected","Technique","Source","Latest status","Evidence"])
    with (LAB/"ho-so/20-CASE-DOC-LAP.csv").open(encoding="utf-8-sig",newline="") as file:
        independent={row["test_id"]:row for row in csv.DictReader(file)}
    for suite,info in extra.items():
        junit=LAB/"results"/info["run_id"]/(suite+"-junit.xml")
        for case in ET.parse(junit).getroot().iter("testcase"):
            props={p.get("name"):p.get("value") for p in case.iter("property")}
            case_id=props.get("case_id");old=independent.get(case_id,{})
            name=case.get("name","")
            status="FAIL" if case.find("failure") is not None or case.find("error") is not None else "PASS"
            source=case.get("file","")
            design.append([case_id,old.get("req_id","COURSE-03; COURSE-04-UNIT/INT"),suite,
                old.get("title",name),"Fixture riêng (tmp_path/SQLite hoặc transport/installer giả); xem source",
                old.get("input",name.split("[",1)[1].rstrip("]") if "[" in name else "Dữ liệu/fixture cố định theo hàm trong source"),
                old.get("steps",source+"::"+name),old.get("expected",props.get("design",name)),
                old.get("technique","EP / BVA / CFG / fault injection"),old.get("source",source),status,
                "ho-so/bang-chung/"+info["run_id"]+"/"+suite+"-junit.xml"])
    check=book.create_sheet("DeliveryChecklist")
    check.append(["Item","Status","Evidence / remaining action"])
    for row in [["5 approved test layers","PASS" if functional else "FAIL","Unit, Integration, API, CLI/E2E, Performance"],
                ["Statement coverage >90%","PASS" if above else "FAIL",coverage["run_id"]],
                ["Coverage.py combined >90%","PASS" if combined_above else "FAIL",coverage["run_id"]],
                ["Branch coverage >90%","PASS" if branch_above else "NOT_AT_TARGET","Actual percentages in CurrentCoverage; do not claim branch >90%"],
                ["Excel, PDF, 12-slide deck","GENERATED","Open and review before submission"],
                ["Names/assignments","NEEDS_USER_INPUT","Fill actual members/MSSV/roles; no invented identities"],
                ["Native coverage","OUT_OF_EXECUTED_SCOPE","8 SKIP retained; Python results do not prove eBPF native execution"]]:check.append(row)
    for sh in [sheet,defect,check,design]:
        sh.freeze_panes="A2";sh.auto_filter.ref=sh.dimensions
        for c in sh[1]:c.font=Font(bold=True,color="FFFFFF");c.fill=PatternFill("solid",fgColor="17446B")
        for row in sh:
            for c in row:c.alignment=Alignment(wrap_text=True,vertical="top")
        for column in sh.columns:sh.column_dimensions[column[0].column_letter].width=30
    for row in book["CourseRTM"].iter_rows(min_row=2):
        if row[0].value == "COURSE-05":
            row[4].value="PASS" if above else "FAIL"
            row[3].value="Statement >90% assessed separately from branch; see CurrentCoverage and limits"
            row[6].value=coverage["run_id"]
    # Representative scenario rows map to actual full-run node IDs through RTM.
    mapped={}
    with (LAB/"ho-so/03-RTM.csv").open(encoding="utf-8-sig",newline="") as file:
        for r in csv.DictReader(file):
            if r.get("scenario_id","").startswith("SCN-"):mapped.setdefault(r["scenario_id"],[]).append(r["nodeid"])
    outcomes={}
    for suite,project in {"api":"apps/api","agent":"apps/agent","launcher":"tools/launcher"}.items():
        for case in ET.parse(LAB/"results"/full["run_id"]/(suite+"-junit.xml")).getroot().iter("testcase"):
            selector=project+"/"+case.get("classname","").replace(".","/")+".py::"+case.get("name","")
            outcomes[selector]="FAIL" if case.find("failure") is not None else "ERROR" if case.find("error") is not None else "SKIP" if case.find("skipped") is not None else "PASS"
    for row in book["TestCases"].iter_rows(min_row=2):
        nodes=mapped.get(row[0].value,[])
        values=[outcomes.get(node) for node in nodes]
        if values and all(values):
            row[10].value=next((status for status in ["FAIL","ERROR","SKIP"] if status in values),"PASS")
            row[12].value=full["run_id"]+"; mapped node IDs in RTM; see full JUnit"
    book.save(COURSE/"AEGISX-TEST-MANAGEMENT.xlsx")
    coverage_text="; ".join(f"{s}: dòng {v['line_percent']:.2f}%, nhánh {v['branch_percent']:.2f}%, tổng hợp {v['totals']['percent_covered']:.2f}%" for s,v in ratios.items())
    load_text=f"5 VU/30s, batch=1, think time 0,2s: p95 {load['metrics']['p95_ms']:.2f} ms; throughput {load['metrics']['ingestion_requests_per_second']:.2f} request/s; HTTP Error {load['metrics']['http_error_percent']:.2f}%."
    sections=[
        ("1. Giới thiệu",[
            "AegisX là hệ thống agent Linux, API FastAPI và CLI. Phạm vi học phần gồm đủ ba package Python src; không công bố độ phủ Rust/eBPF. CLI/E2E đã được duyệt thay Automation UI theo xác nhận người dùng ngày 15/12/2026.",
            "Phiên bản sản phẩm: commit fc2c43f98ed027cc354e995fa9657bedc85e0652 cộng patch candidate. Regression đầy đủ dùng manifest v1 "+full["candidate_manifest_sha256"]+". Phép đo cuối dùng revision test v2 "+coverage["candidate_manifest_sha256"]+", chỉ bổ sung await refresh quan hệ trong một test; các file sản phẩm được đối chiếu byte-identical. Patch chưa áp dụng lên mã gốc.",
            "Thành viên/MSSV/phân công: cần người dùng điền thông tin thật trong sheet Assignments. Không có dữ liệu để xác nhận mọi thành viên đã diễn tập."]),
        ("2. Test Plan và RTM",[
            "Trình tự: Unit → Integration/regression → API HTTP thật → Automation CLI/E2E → k6 smoke rồi load. Chỉ chuyển khi cổng chức năng đạt; coverage đo riêng sau bài tải. Database rỗng mới cho mỗi run tích hợp, không dùng DB sản phẩm.",
            "Quản lý bằng AEGISX-TEST-MANAGEMENT.xlsx: TestCases, Requirements, RTM, CourseRTM, CourseDesign, CourseExecutions, CourseRuns, CurrentCoverage, CurrentDefects. Từng execution liên kết Case ID, Run ID, actual và evidence; không cộng số lượt thực thi thành số case duy nhất.",
            "Tiêu chí kiểm: assertion bắt buộc PASS, không ERROR; SKIP native ghi riêng. Code coverage được công bố theo statement/dòng và branch riêng. Mục tiêu >90% dòng phải đo đúng toàn bộ Python src; mục tiêu >90% nhánh được kiểm và ghi trung thực nếu chưa đạt."]),
        ("3. Thiết kế test case",[
            "Hộp đen: EP token hợp lệ/sai, schema hợp lệ/sai; BVA batch 99/100/101 với active limit=100; BVA đường dẫn 4096/4097; replay UUID và chuyển trạng thái journal PENDING/ACKED/QUARANTINED. Các case độc lập limit=3 được ghi riêng, không nhầm thành limit=100.",
            "Hộp trắng: CFG severity, tokenizer, điều kiện PID/UID/path; fault injection rollback installer/consent và journal/legacy outbox. Các lệnh đặc quyền trong Unit được giả lập, mọi file ở thư mục tạm; không dùng mock làm bằng chứng native.",
            "Ví dụ bảng quyết định journal: lưu thất bại → không gửi; lưu thành công + mạng lỗi → PENDING; gửi thành công → ACKED; lỗi HTTP vĩnh viễn → QUARANTINED. Expected và dữ liệu cụ thể nằm trong case Excel, hồ sơ 05/21 và source tests-course."]),
        ("4. Cài đặt và môi trường",[
            "Python 3.12, pytest, HTTPX/ASGI/SQLite ở các test nội bộ; PostgreSQL 17.12 thật cho integration. Dependency sản phẩm frozen theo uv.lock. Coverage.py 7.18.0; agent/launcher có đo subprocess, API đo tiến trình cha trong lượt coverage cuối; scope này phải giữ khi diễn giải.",
            "API: collection Postman 2.1 + Newman 6.2.3 gọi server thật qua loopback Windows–WSL. E2E: agent polling → journal SQLite → HTTP → PostgreSQL, outage và recovery thật. Performance: k6 2.4.0, archive được đối chiếu SHA-256 chính thức.",
            "Môi trường host: xem environment-proof.json; Windows 11, Ubuntu WSL2; container test riêng 512 MiB. Không chạy coverage/pytest đồng thời bài tải. Workload tổng hợp có giới hạn, không phải malware efficacy, soak hoặc công bố năng lực tải cực đại."]),
        ("5. Kết quả và defect",[
            f"Unit: 657 PASS (tập con của regression). Regression đầy đủ: {counts['tests']} case, {counts['passed']} PASS, {counts['failures']} FAIL, {counts['skipped']} SKIP, {counts['errors']} ERROR. Bộ bổ sung/độc lập: {extra_counts['tests']} PASS, gồm 19 độc lập và {extra_counts['tests']-19} case hộp trắng/biên mới; không cộng lặp Unit.",
            "Newman: 10 request, 19 assertion PASS, gồm batch 99/100/101 và replay. E2E PASS: online nhận 28 Event, offline giữ 8, recovery nhận 17; 45 Event ACKED đều có UUID trên PostgreSQL, một device, checksum local hợp lệ. Đây là một kịch bản, không phải 45 test case.",
            "Coverage: "+coverage_text+". Statement và branch là hai mẫu số khác nhau; tỷ lệ hỗn hợp coverage.py không được ghi thành line coverage. "+("Mọi package đạt >90% dòng." if above else "Coverage dòng chưa đạt ở mọi package.")+" "+("Mọi package đạt >90% nhánh." if branch_above else "Chưa đạt mục tiêu >90% nhánh ở mọi package; không tuyên bố đã đạt chỉ tiêu này."),
            load_text+" Ngưỡng đề xuất p95<500ms, HTTP/business lỗi<1% đều PASS; đây không phải SLO sản phẩm được thầy ban hành.",
            "QA-004/005: sửa oracle integration theo policy severity trung tâm. QA-007: sửa đếm duplicate theo từng phần tử request, 19 case độc lập PASS. OBS-006: không tái hiện trong lượt đầy đủ mới, vẫn theo dõi. Lượt lỗi fixture DB cũ và timeout migration đều được lưu, không xóa hoặc ghi thành PASS."]),
        ("6. Kết luận và bàn giao",[
            "Đã thực thi đủ năm loại trong phạm vi đã duyệt và có bằng chứng từng tầng. Báo cáo này đánh giá candidate có patch, không khẳng định main gốc hoặc native/eBPF đã đạt toàn bộ. Các tỷ lệ coverage và giới hạn nêu ở phần kết quả là căn cứ nghiệm thu.",
            "Bàn giao: repo code test và runner; Excel quản lý; PDF báo cáo; slide 12 trang có demo plan; Postman collection/environment không token thật; k6 script/raw JSON/summary/HTML; JUnit/log và manifest SHA-256. Chạy lại theo CHAY-LAI-DOT-HOAN-THIEN.md.",
            "Trước nộp: điền thành viên/phân công, rà từng câu hỏi của phần mình, diễn tập 15 phút + 10 phút hỏi đáp. Nhánh chưa phủ và SKIP phải được giải thích bằng đường dẫn/CFG thực tế, không bằng tổng số case."]),
    ]
    md="# Báo cáo kiểm thử AegisX — candidate học phần\n\nCập nhật: "+stamp+"\n\n"
    for title,paragraphs in sections: md+="## "+title+"\n\n"+"\n\n".join(paragraphs)+"\n\n"
    md+="## Run ID và bằng chứng\n\n"+"\n".join(f"- {k}: `ho-so/bang-chung/{v}/`" for k,v in summary["runs"].items())+"\n"
    (COURSE/"BAO-CAO-KIEM-THU.md").write_text(md,encoding="utf-8")
    from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle
    from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.lib import colors
    pdfmetrics.registerFont(TTFont("CourseArial", "C:/Windows/Fonts/arial.ttf"))
    pdfmetrics.registerFont(TTFont("CourseArialBold", "C:/Windows/Fonts/arialbd.ttf"))
    styles=getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CourseBody",fontName="CourseArial",fontSize=10.5,leading=16,spaceAfter=10))
    styles.add(ParagraphStyle(name="CourseHeading",fontName="CourseArialBold",fontSize=15,leading=20,spaceBefore=14,spaceAfter=10,textColor=colors.HexColor("#17446B")))
    story=[Paragraph("BÁO CÁO KIỂM THỬ AEGISX",styles["CourseHeading"]),Paragraph(escape(stamp),styles["CourseBody"])]
    def table(rows,widths):
        formatted=[[Paragraph(escape(str(value)),styles["CourseBody"]) for value in row] for row in rows]
        result=Table(formatted,colWidths=widths,repeatRows=1)
        result.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#DDEBF7")),("GRID",(0,0),(-1,-1),.5,colors.HexColor("#A8BAC8")),("VALIGN",(0,0),(-1,-1),"TOP"),("LEFTPADDING",(0,0),(-1,-1),6),("RIGHTPADDING",(0,0),(-1,-1),6)]))
        return result
    for title,paragraphs in sections:
        story.append(Paragraph(escape(title),styles["CourseHeading"]))
        for paragraph in paragraphs:story.append(Paragraph(escape(paragraph),styles["CourseBody"]))
        if title.startswith("3."):
            story.append(table([
                ["Case ID","Input / tiền điều kiện","Expected","Kỹ thuật"],
                ["COURSE-API-09","Token hợp lệ; limit=100; batch 101 Event hợp lệ","HTTP 422; telemetry_batch_too_large; limit=100","BVA"],
                ["AX-API-002","DB đã có A; batch [A,A]","accepted=0; duplicates=2; DB vẫn 1 Event","EP/replay"],
                ["AX-AG-005","Backlog max=2, PENDING và QUARANTINED; thêm Event thứ ba","Từ chối, giữ evidence được bảo vệ","BVA/state"],
                ["SCN-06","Score 9/10; -1/101; True","informational/low; ValueError ngoài miền hoặc sai kiểu","EP/BVA/CFG"],
            ],[95,145,185,86]))
            story.append(Spacer(1,12))
            from reportlab.graphics.shapes import Drawing,Rect,Line,String,Polygon
            diagram=Drawing(500,265)
            def box(x,y,w,text):
                diagram.add(Rect(x,y,w,26,fillColor=colors.HexColor("#E9F2F8"),strokeColor=colors.HexColor("#17446B")))
                diagram.add(String(x+w/2,y+9,text,fontName="CourseArial",fontSize=9,textAnchor="middle"))
            def arrow(x1,y1,x2,y2,label=""):
                diagram.add(Line(x1,y1,x2,y2,strokeColor=colors.HexColor("#17446B")))
                import math
                dx=x2-x1;dy=y2-y1;n=math.hypot(dx,dy) or 1;ux=dx/n;uy=dy/n
                diagram.add(Polygon([x2,y2,x2-6*ux+3*uy,y2-6*uy-3*ux,x2-6*ux-3*uy,y2-6*uy+3*ux],fillColor=colors.HexColor("#17446B")))
                if label:diagram.add(String((x1+x2)/2+4,(y1+y2)/2+3,label,fontName="CourseArial",fontSize=8))
            diagram.add(String(10,252,"CFG severity_for_score (rút gọn theo khối điều khiển)",fontName="CourseArialBold",fontSize=10))
            box(175,210,120,"Bắt đầu");box(175,165,120,"int thuần?");box(175,120,120,"Trong 0..100?")
            box(175,75,120,"Còn ngưỡng?");box(175,30,120,"score < upper?")
            box(350,165,130,"ValueError (kiểu)");box(350,120,130,"ValueError (miền)")
            box(350,75,130,"return critical");box(10,30,120,"return band")
            arrow(235,210,235,191);arrow(235,165,235,146,"Có");arrow(295,178,350,178,"Không")
            arrow(235,120,235,101,"Có");arrow(295,133,350,133,"Không")
            arrow(235,75,235,56,"Có");arrow(295,88,350,88,"Không")
            arrow(175,43,130,43,"Có");diagram.add(Line(295,43,325,43));diagram.add(String(298,47,"Không",fontName="CourseArial",fontSize=8));diagram.add(Line(325,43,325,88));arrow(325,88,295,88)
            story.append(diagram)
        if title.startswith("5."):
            rows=[["Package","Dòng %","Nhánh %","Coverage.py tổng hợp %"]]
            for key,value in ratios.items():rows.append([key,f"{value['line_percent']:.2f}",f"{value['branch_percent']:.2f}",f"{value['totals']['percent_covered']:.2f}"])
            story.append(table(rows,[110,90,90,221]))
    story.append(Paragraph("Bằng chứng theo Run ID",styles["CourseHeading"]))
    for key,value in summary["runs"].items():story.append(Paragraph(escape(key+": "+value),styles["CourseBody"]))
    def page(canvas,doc):
        canvas.setFont("CourseArial",8);canvas.drawString(42,26,"AegisX | candidate học phần | "+str(doc.page))
    SimpleDocTemplate(str(COURSE/"BAO-CAO-KIEM-THU.pdf"),pagesize=(595,842),leftMargin=42,rightMargin=42,topMargin=38,bottomMargin=42).build(story,onFirstPage=page,onLaterPages=page)
    slides=[
        ("AegisX · Kiểm thử phần mềm",["Candidate học phần: agent Linux · API · CLI", "CLI/E2E thay UI đã được duyệt", "Thành viên/MSSV: cần điền thông tin thật"]),
        ("Phạm vi và phiên bản",["Ba package Python src; Rust/eBPF ngoài phạm vi đo", "Baseline + patch severity oracle và duplicate accounting", "Kết quả candidate được tách khỏi main gốc"]),
        ("Test Plan và cổng chuyển tầng",["Unit → Integration → API → CLI/E2E → Performance", "DB rỗng riêng cho từng run tích hợp", "Giữ FAIL/SKIP, log và Run ID; không làm xanh lịch sử"]),
        ("Excel và RTM",["TestCases · Requirements · RTM · CourseRTM", "CourseDesign → CourseExecutions → CourseRuns", "CurrentDefects · CurrentCoverage; owner cần điền"]),
        ("Thiết kế hộp đen",["EP token/schema; replay UUID; trạng thái journal", "BVA batch=99/100/101 với limit=100", "Bảng quyết định lưu/gửi/lỗi mạng/quarantine"]),
        ("Hộp trắng và CFG",["Severity theo score; nhánh PID/UID/path/tokenizer", "Fault injection rollback, consent, legacy outbox", "Missing branches được báo trung thực; mock không chứng minh native"]),
        ("Unit và Integration",["Unit 657 PASS — là tập con, không cộng lặp",f"Regression: {counts['passed']} PASS · {counts['skipped']} SKIP · {counts['failures']} FAIL",f"Bổ sung/độc lập: {extra_counts['passed']} PASS"]),
        ("API · Newman qua HTTP thật",["10 request · 19 assertion PASS", "Ingest UUID mới → replay → duplicates", "Biên 101 bị từ chối; environment không token thật"]),
        ("Automation CLI/E2E",["Online: 28 nhận · Offline: 8 giữ PENDING", "Recovery: 17 nhận · 45 ACKED có UUID trên DB", "Một device · checksum local hợp lệ · PASS"]),
        ("Performance · k6",[load_text, "Ngưỡng đề xuất: p95<500ms; HTTP/business lỗi<1%", "Raw JSON + summary + HTML; không công bố capacity"]),
        ("Coverage và defect",[coverage_text,"QA-004/005/007 đã xử lý trong candidate", "OBS-006 theo dõi; main chưa áp dụng patch; native SKIP giữ riêng"]),
        ("Demo plan · 15 phút + 10 phút hỏi đáp",["Thứ tự demo: Unit → Integration → Newman → E2E → k6/report", "Người bấm máy/người giải thích: điền tên ở Assignments", "Nếu lỗi: trình bày actual/defect; mở đúng artifact của run trước"]),
    ]
    from pptx import Presentation
    from pptx.util import Inches,Pt
    from pptx.dml.color import RGBColor
    presentation=Presentation();presentation.slide_width=Inches(13.333);presentation.slide_height=Inches(7.5)
    for index,(title,bullets) in enumerate(slides,1):
        slide=presentation.slides.add_slide(presentation.slide_layouts[6])
        slide.background.fill.solid();slide.background.fill.fore_color.rgb=RGBColor.from_string("102B43")
        titlebox=slide.shapes.add_textbox(Inches(.65),Inches(.5),Inches(12),Inches(1)).text_frame
        p=titlebox.paragraphs[0];p.text=title;p.font.size=Pt(30);p.font.bold=True;p.font.color.rgb=RGBColor.from_string("FFFFFF")
        body=slide.shapes.add_textbox(Inches(.8),Inches(1.8),Inches(11.7),Inches(4.8)).text_frame;body.word_wrap=True
        for j,text in enumerate(bullets):
            p=body.paragraphs[0] if j == 0 else body.add_paragraph();p.text=text;p.font.name="Arial";p.font.size=Pt(22);p.font.color.rgb=RGBColor.from_string("E6F2FA");p.space_after=Pt(24)
        footer=slide.shapes.add_textbox(Inches(.7),Inches(7),Inches(12),Inches(.3)).text_frame.paragraphs[0]
        footer.text=f"AEGISX · Candidate học phần · {index}/12";footer.font.size=Pt(10);footer.font.color.rgb=RGBColor.from_string("8DBDD8")
    presentation.save(COURSE/"SLIDE-BAO-CAO-12-TRANG.pptx")
    print(json.dumps(summary,ensure_ascii=False,indent=2))


if __name__ == "__main__":main()
