import sys
sys.path.insert(0, "/home/nguyenloc/Documents/DuanCode/AegisX/docs/report-assets")
from svgkit import SVG, PALETTE as P  # noqa: E402

OUT = "/home/nguyenloc/Documents/DuanCode/AegisX/docs/report-assets/svg"
import os  # noqa: E402
os.makedirs(OUT, exist_ok=True)


# ---------- H1: Kiến trúc tổng thể ----------
def h1():
    s = SVG(1120, 600)
    s.group(30, 55, 330, 470, "Máy chủ Linux được giám sát")
    s.box(70, 95, 250, 55, ["Tiến trình (fork / exec / exit)"], P["green_f"], P["green_s"], 14)
    s.box(70, 210, 250, 70, ["eBPF helper (nhân Linux)", "exec · fork · exit · uid · comm"],
          P["green_f"], P["green_s"], 13.5)
    s.box(70, 350, 250, 72, ["Agent — ảnh chụp /proc", "argv đầy đủ (bounded)"],
          P["green_f"], P["green_s"], 13.5)
    s.line(195, 150, 195, 210)
    s.lbl(195, 182, "quan sát")
    s.line(195, 150, 195, 350, arrow=True)
    # host -> API
    s.box(450, 150, 230, 72, ["API FastAPI", "ingest + xác thực thiết bị"],
          P["blue_f"], P["blue_s"], 14)
    s.path("M320 245 C 390 245, 400 186, 450 186", arrow=True)
    s.lbl(390, 150, "telemetry (HTTP)")
    s.box(450, 285, 230, 72, ["Detection Engine", "28 luật tất định"], P["orange_f"],
          P["orange_s"], 14)
    s.line(565, 222, 565, 285)
    s.box(760, 250, 300, 120,
          ["PostgreSQL", "events · detections", "incidents · candidates",
           "(SQLAlchemy + Alembic)"], P["purple_f"], P["purple_s"], 13.5)
    s.line(680, 321, 760, 310)
    s.lbl(720, 300, "Event+Detection")
    # CLI
    s.box(450, 430, 610, 70, ["CLI  aegisx", "live · scan · detections · incidents · notify"],
          P["blue_f"], P["blue_s"], 14)
    s.line(820, 370, 760, 430, arrow=True)
    s.lbl(810, 405, "truy vấn")
    s.text(560, 528, "aegisx live / scan đọc trực tiếp /proc và tệp — không qua cơ sở dữ liệu",
           12.5, P["muted"], italic=True)
    s.save(f"{OUT}/h1_kientruc.svg")


# ---------- H2: Hai đường bằng chứng ----------
def h2():
    s = SVG(1020, 560)
    s.box(360, 40, 300, 56, ["Tiến trình trên máy Linux"], P["gray_f"], P["gray_s"], 15)
    # left eBPF
    s.box(70, 150, 360, 70, ["Đường eBPF — THỜI GIAN THỰC", "bắt exec/fork/exit ngay trong nhân"],
          P["green_f"], P["green_s"], 14)
    s.box(70, 270, 360, 72, ["Danh tính mạnh (provenance)",
          "device · boot_id · pid · start_time"], P["green_f"], P["green_s"], 13.5)
    s.box(70, 395, 360, 62, ["KHÔNG có argv (đối số lệnh)"], P["red_f"], P["red_s"], 14)
    s.line(430, 96, 250, 150)
    s.line(250, 220, 250, 270)
    s.line(250, 342, 250, 395)
    # right snapshot
    s.box(590, 150, 360, 70, ["Đường snapshot /proc — HẬU KIỂM (~giây)",
          "ảnh chụp định kỳ, có argv đầy đủ"], P["blue_f"], P["blue_s"], 13.5)
    s.box(590, 270, 360, 72, ["Chạy 28 luật hành vi", "trên dòng lệnh đầy đủ"],
          P["orange_f"], P["orange_s"], 14)
    s.box(590, 395, 360, 62, ["Có thể BỎ LỠ tiến trình quá ngắn"], P["yellow_f"],
          P["yellow_s"], 13.5)
    s.line(590, 96, 770, 150)
    s.line(770, 220, 770, 270)
    s.line(770, 342, 770, 395)
    s.text(510, 500, "Hai đường bổ trợ nhau: eBPF cho danh tính, snapshot cho hành vi lệnh",
           13, P["muted"], italic=True)
    s.save(f"{OUT}/h2_hai_duong.svg")


# ---------- H3: Luồng dữ liệu phát hiện ----------
def h3():
    s = SVG(1180, 320)
    xs = [20, 250, 480, 710, 940]
    boxes = [
        (["Telemetry", "(envelope)"], P["gray_f"], P["gray_s"]),
        (["Ingest", "ánh xạ Event"], P["blue_f"], P["blue_s"]),
        (["Engine + Registry", "chọn luật theo loại"], P["orange_f"], P["orange_s"]),
        (["Rule.evaluate()", "→ Detection + điểm"], P["orange_f"], P["orange_s"]),
        (["Candidate ≥ 80", "→ Incident OPEN"], P["purple_f"], P["purple_s"]),
    ]
    for x, (ln, f, st) in zip(xs, boxes):
        s.box(x, 90, 200, 80, ln, f, st, 13.5)
    for i in range(4):
        s.line(xs[i] + 200, 130, xs[i + 1], 130)
    s.text(590, 220, "Event và Detection được ghi trong cùng một giao dịch (transaction)",
           13, P["muted"], italic=True)
    s.text(590, 248, "Incident = OPEN / UNDETERMINED — ca cần người xử lý, không tự chặn",
           13, P["muted"], italic=True)
    s.save(f"{OUT}/h3_luong_dulieu.svg")


# ---------- H4: Sơ đồ lớp engine ----------
def cls(s, x, y, w, name, attrs, h_name=26, rowh=20):
    h = h_name + rowh * len(attrs) + 8
    s.rect(x, y, w, h, "#FFFFFF", P["blue_s"], rx=4, sw=1.6)
    s.rect(x, y, w, h_name, P["blue_f"], P["blue_s"], rx=4, sw=1.6)
    s.text(x + w / 2, y + h_name / 2, name, 14, P["accent"], bold=True)
    s.line(x, y + h_name, x + w, y + h_name, P["blue_s"], 1.2, arrow=False)
    for i, a in enumerate(attrs):
        s.text(x + 10, y + h_name + 14 + i * rowh, a, 12.5, P["ink"], anchor="start")
    return h


def h4():
    s = SVG(1040, 580)
    cls(s, 400, 30, 260, "DetectionEngine", ["+ evaluate(event) : Detection[]"])
    cls(s, 400, 150, 260, "RuleRegistry",
        ["+ register(rule)", "+ rules_for(event_type)", "- chỉ mục theo loại sự kiện"])
    cls(s, 390, 300, 280, "«abstract» DetectionRule",
        ["rule_id · name · category", "severity · score_contribution", "event_types",
         "+ evaluate(event) : RuleMatch"])
    cls(s, 60, 470, 250, "ExecutionRule", ["context exec/UID/FD"])
    cls(s, 395, 470, 270, "CommandRule (×22)",
        ["predicate(argv) → bool", "reverse shell · evasion · ..."])
    cls(s, 740, 470, 250, "ListenerRule", ["network.listener_opened"])
    cls(s, 730, 300, 280, "DetectionResult",
        ["rule_id · severity", "score_contribution", "reason · evidence_event_ids"])
    cls(s, 730, 150, 280, "severity.py",
        ["+ severity_for_score(score)", "(một nguồn sự thật)"])
    s.line(530, 82, 530, 150)
    s.lbl(530, 116, "dùng")
    s.line(530, 230, 530, 300)
    s.lbl(530, 266, "quản lý")
    # inheritance (hollow triangle approximated by arrowless lines to parent)
    s.line(185, 470, 460, 408, arrow=False, sw=1.4)
    s.line(530, 470, 530, 408, arrow=False, sw=1.4)
    s.line(865, 470, 600, 408, arrow=False, sw=1.4)
    s.text(530, 445, "kế thừa", 12, P["muted"])
    s.line(670, 360, 730, 360)
    s.lbl(700, 345, "tạo ra")
    s.line(660, 330, 730, 200)
    s.lbl(705, 255, "dùng")
    s.save(f"{OUT}/h4_lop_engine.svg")


# ---------- H5: Pipeline chấm điểm → severity ----------
def h5():
    s = SVG(1040, 460)
    s.box(40, 60, 230, 70, ["Điểm đóng góp", "score ∈ [0, 100]"], P["gray_f"], P["gray_s"], 14)
    s.box(330, 60, 260, 70, ["severity_for_score(score)", "(một nguồn sự thật)"],
          P["orange_f"], P["orange_s"], 13.5)
    s.line(270, 95, 330, 95)
    # band table
    bands = [("0–9", "informational", P["gray_f"]), ("10–29", "low", P["blue_f"]),
             ("30–59", "medium", P["yellow_f"]), ("60–79", "high", P["purple_f"]),
             ("80–100", "critical", P["red_f"])]
    bx, by = 650, 40
    s.text(bx + 170, by - 2, "Dải severity", 13.5, P["accent"], bold=True)
    for i, (rng, lab, col) in enumerate(bands):
        y = by + 14 + i * 40
        s.rect(bx, y, 110, 34, col, P["gray_s"], rx=4, sw=1.2)
        s.text(bx + 55, y + 17, rng, 13, P["ink"], bold=True)
        s.text(bx + 125, y + 17, lab, 13, P["ink"], anchor="start")
    s.line(590, 95, 650, 95)
    # policy note
    s.box(40, 210, 550, 100,
          ["Chính sách tổ hợp (đa chiều):",
           "• lấy điểm lớn nhất theo từng chiều độc lập",
           "• +10 nếu có chiều độc lập thứ hai (tối đa 100)",
           "• lặp cùng một luật KHÔNG làm điểm phồng lên"],
          "#FBFCFE", P["gray_s"], 13.5, bold_first=True)
    s.box(40, 340, 550, 70, ["Promotion: score ≥ 80 + confidence high",
          "→ Incident OPEN / UNDETERMINED (không tự chặn)"],
          P["purple_f"], P["purple_s"], 13.5)
    s.text(815, 300, "Severity = mức độ cần soi,", 13, P["muted"], italic=True)
    s.text(815, 322, "không phải xác suất là mã độc", 13, P["muted"], italic=True)
    s.save(f"{OUT}/h5_chamdiem.svg")


for fn in (h1, h2, h3, h4, h5):
    fn()
print("done A")
