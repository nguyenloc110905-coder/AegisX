#!/usr/bin/env python3
"""Sinh sơ đồ tiếng Việt cho báo cáo môn Kiểm thử phần mềm (AegisX).

Cùng phong cách bản VIET_HOA của PROJECT_1 (PIL/Liberation Serif, tiêu đề navy,
hộp bo góc màu). Dữ liệu trên biểu đồ kết quả/độ bao phủ lấy từ lần đo thật
(docs/testing/data/). Chạy: python docs/testing/report-build/diagrams.py
"""
from __future__ import annotations

import math
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
OUT = HERE / "assets"
WIDTH, HEIGHT = 2400, 1350

FR = "/usr/share/fonts/liberation-serif-fonts/LiberationSerif-Regular.ttf"
FB = "/usr/share/fonts/liberation-serif-fonts/LiberationSerif-Bold.ttf"
FI = "/usr/share/fonts/liberation-serif-fonts/LiberationSerif-Italic.ttf"

INK, MUTED, NAVY = "#172033", "#586579", "#174A7E"
BLUE, BLUE_LINE = "#DCEBFA", "#3C78B4"
GREEN, GREEN_LINE = "#E1F2E7", "#3D8B5B"
ORANGE, ORANGE_LINE = "#FFF0D9", "#C87816"
PURPLE, PURPLE_LINE = "#EEE6FA", "#7653A6"
RED, RED_LINE = "#FBE1E1", "#B33A3A"
GRAY, GRAY_LINE = "#EFF2F5", "#8793A3"
YELLOW, YELLOW_LINE = "#FFF7CC", "#A98500"


def font(size, *, bold=False, italic=False):
    return ImageFont.truetype(FB if bold else FI if italic else FR, size=size)


class Diagram:
    def __init__(self, title, subtitle=""):
        self.image = Image.new("RGB", (WIDTH, HEIGHT), "white")
        self.draw = ImageDraw.Draw(self.image)
        self.draw.text((WIDTH // 2, 58), title, font=font(55, bold=True), fill=NAVY, anchor="mm")
        if subtitle:
            self.draw.text((WIDTH // 2, 112), subtitle, font=font(31, italic=True), fill=MUTED, anchor="mm")

    def text(self, x, y, value, *, size=34, bold=False, italic=False, fill=INK, anchor="mm"):
        self.draw.text((x, y), value, font=font(size, bold=bold, italic=italic), fill=fill, anchor=anchor)

    def multiline(self, x, y, value, *, width_chars=30, size=34, bold_first=False, fill=INK):
        lines = []
        if isinstance(value, list):
            for item in value:
                lines.extend(textwrap.wrap(item, width_chars) or [""])
        else:
            lines = textwrap.wrap(value, width_chars) or [""]
        lh = int(size * 1.18)
        sy = y - (len(lines) - 1) * lh // 2
        for i, line in enumerate(lines):
            self.text(x, sy + i * lh, line, size=size, bold=bold_first and i == 0, fill=fill)

    def box(self, x, y, w, h, value, *, fill=BLUE, outline=BLUE_LINE, size=34, width_chars=28, radius=24, bold_first=True):
        self.draw.rounded_rectangle((x, y, x + w, y + h), radius=radius, fill=fill, outline=outline, width=5)
        self.multiline(x + w // 2, y + h // 2, value, width_chars=width_chars, size=size, bold_first=bold_first)

    def arrow(self, x1, y1, x2, y2, *, label="", color=NAVY, dashed=False, size=29):
        if dashed:
            steps = 18
            for i in range(0, steps, 2):
                a, b = i / steps, min((i + 1) / steps, 1)
                self.draw.line((x1 + (x2 - x1) * a, y1 + (y2 - y1) * a, x1 + (x2 - x1) * b, y1 + (y2 - y1) * b), fill=color, width=5)
        else:
            self.draw.line((x1, y1, x2, y2), fill=color, width=6)
        ang = math.atan2(y2 - y1, x2 - x1)
        L, sp = 24, 0.55
        p1 = (x2 - L * math.cos(ang - sp), y2 - L * math.sin(ang - sp))
        p2 = (x2 - L * math.cos(ang + sp), y2 - L * math.sin(ang + sp))
        self.draw.polygon(((x2, y2), p1, p2), fill=color)
        if label:
            mx, my = (x1 + x2) // 2, (y1 + y2) // 2
            bbox = self.draw.textbbox((mx, my), label, font=font(size), anchor="mm")
            self.draw.rounded_rectangle((bbox[0] - 10, bbox[1] - 4, bbox[2] + 10, bbox[3] + 4), radius=7, fill="white")
            self.text(mx, my, label, size=size, fill=MUTED)

    def diamond(self, cx, cy, w, h, value):
        pts = ((cx, cy - h // 2), (cx + w // 2, cy), (cx, cy + h // 2), (cx - w // 2, cy))
        self.draw.polygon(pts, fill=YELLOW, outline=YELLOW_LINE)
        self.draw.line(pts + (pts[0],), fill=YELLOW_LINE, width=5)
        self.multiline(cx, cy, value, width_chars=18, size=29, bold_first=True)

    def save(self, name):
        OUT.mkdir(parents=True, exist_ok=True)
        self.image.save(OUT / name, format="PNG", dpi=(300, 300), optimize=True)


# ========================================================================
# 1. QUY TRÌNH KIỂM THỬ (4 bước)
# ========================================================================
def d_process():
    d = Diagram("QUY TRÌNH KIỂM THỬ ÁP DỤNG", "Bốn bước từ lập kế hoạch đến báo cáo, có vòng lặp sửa lỗi")
    steps = [
        ("1. LẬP KẾ HOẠCH", "Xác định phạm vi FN_001–006, tiêu chí, công cụ", GREEN, GREEN_LINE),
        ("2. THIẾT KẾ CA", "BVA, phân vùng tương đương, bảng quyết định", BLUE, BLUE_LINE),
        ("3. THỰC THI", "pytest (engine) + Newman (API) tự động", ORANGE, ORANGE_LINE),
        ("4. BÁO CÁO", "TEST REPORT, độ bao phủ, nhật ký lỗi", PURPLE, PURPLE_LINE),
    ]
    x, y, w, h, gap = 120, 480, 480, 300, 100
    for i, (t, s, fc, oc) in enumerate(steps):
        cx = x + i * (w + gap)
        d.box(cx, y, w, h, [t, s], fill=fc, outline=oc, size=33, width_chars=24)
        if i < 3:
            d.arrow(cx + w, y + h // 2, cx + w + gap, y + h // 2)
    # vòng lặp sửa lỗi: từ Báo cáo quay lại Thiết kế ca
    d.arrow(x + 3 * (w + gap) + w // 2, y + h, x + (w + gap) + w // 2, y + h + 190, dashed=True, color=RED_LINE)
    d.text((x + 3 * (w + gap) + w // 2 + x + (w + gap) + w // 2) // 2, y + h + 150,
           "Phát hiện lỗi → sửa → kiểm lại (hồi quy)", size=30, italic=True, fill=RED_LINE)
    d.save("01-quy-trinh-kiem-thu.png")


# ========================================================================
# 2. MÔ HÌNH CHỮ V
# ========================================================================
def d_vmodel():
    d = Diagram("MÔ HÌNH CHỮ V", "Mỗi pha phát triển (trái) gắn với một mức kiểm thử (phải)")
    left = [
        ("Yêu cầu", 300, 320), ("Phân tích", 470, 470), ("Thiết kế", 640, 620), ("Lập trình", 810, 770),
    ]
    right = [
        ("Kiểm thử chấp nhận", 2100, 320, "Demo chặn tái lập"),
        ("Kiểm thử hệ thống", 1930, 470, "CLI + API qua HTTP"),
        ("Kiểm thử tích hợp", 1760, 620, "API + PostgreSQL"),
        ("Kiểm thử đơn vị", 1590, 770, "severity, risk, luật"),
    ]
    for t, x, y in left:
        d.box(x - 180, y - 55, 360, 110, t, fill=BLUE, size=32)
    for t, x, y, s in right:
        d.box(x - 200, y - 60, 400, 120, [t, s], fill=GREEN, size=30, width_chars=22)
    # đáy chữ V
    d.box(900, 950, 600, 110, "Mã nguồn / tích hợp", fill=ORANGE, size=32)
    # nối ngang (mức ↔ pha)
    for (lt, lx, ly), (rt, rx, ry, rs) in zip(left, right):
        d.arrow(lx + 180, ly, rx - 200, ry, dashed=True, color=GRAY_LINE)
    d.text(1200, 1180, "AegisX kiểm thử mạnh ở mức đơn vị và tích hợp; mức hệ thống/chấp nhận kiểm bằng CLI và demo",
           size=30, italic=True, fill=MUTED)
    d.save("02-mo-hinh-chu-v.png")


# ========================================================================
# 3. GIÁ TRỊ BIÊN (trục số severity)
# ========================================================================
def d_bva():
    d = Diagram("PHÂN TÍCH GIÁ TRỊ BIÊN – NGƯỠNG SEVERITY", "severity_for_score ánh xạ điểm 0..100 sang 5 mức; chọn giá trị tại/ sát mỗi ngưỡng")
    x0, x1, y = 180, 2220, 640
    bands = [(0, 10, "informational", GREEN, GREEN_LINE), (10, 30, "low", BLUE, BLUE_LINE),
             (30, 60, "medium", YELLOW, YELLOW_LINE), (60, 80, "high", ORANGE, ORANGE_LINE),
             (80, 100, "critical", RED, RED_LINE)]
    sx = lambda v: x0 + (x1 - x0) * v / 100
    for lo, hi, name, fc, oc in bands:
        d.draw.rectangle((sx(lo), y - 70, sx(hi), y + 70), fill=fc, outline=oc, width=4)
        d.text((sx(lo) + sx(hi)) / 2, y, name, size=30, bold=True)
        d.text((sx(lo) + sx(hi)) / 2, y - 105, f"[{lo},{hi})", size=26, fill=MUTED)
    # điểm BVA
    pts = [(0, "0"), (9, "9"), (10, "10"), (29, "29"), (30, "30"), (59, "59"), (60, "60"), (79, "79"), (80, "80"), (100, "100")]
    for v, lab in pts:
        d.draw.line((sx(v), y + 70, sx(v), y + 150), fill=NAVY, width=4)
        d.draw.ellipse((sx(v) - 9, y + 142, sx(v) + 9, y + 160), fill=NAVY)
        d.text(sx(v), y + 195, lab, size=27, fill=NAVY)
    d.text(1200, y + 300, "Biên miền: −1 và 101 → ValueError;  kiểu sai (True, 59.9) → ValueError",
           size=31, italic=True, fill=MUTED)
    d.text(1200, y + 370, "14 ca TC-SEV-01..14  →  14/14 PASS", size=34, bold=True, fill=GREEN_LINE)
    d.save("03-gia-tri-bien.png")


# ========================================================================
# 4. PHÂN VÙNG TƯƠNG ĐƯƠNG
# ========================================================================
def d_equiv():
    d = Diagram("PHÂN VÙNG TƯƠNG ĐƯƠNG – BỘ NHẬN DẠNG DÒNG LỆNH", "Chia đầu vào argv thành vùng độc (phải khớp luật) và vùng lành (không được khớp)")
    d.box(150, 300, 950, 620, "", fill="#FDECEC", outline=RED_LINE)
    d.text(625, 360, "VÙNG ĐỘC – kỳ vọng KHỚP luật", size=34, bold=True, fill=RED_LINE)
    for i, t in enumerate(["bash … /dev/tcp (reverse shell)", "nc -e /bin/sh", "python socket shell",
                            "curl … | sh", "systemctl stop auditd"]):
        d.box(200, 430 + i * 92, 850, 76, t, fill=RED, outline=RED_LINE, size=29, bold_first=False)
    d.box(1300, 300, 950, 620, "", fill="#ECF6EF", outline=GREEN_LINE)
    d.text(1775, 360, "VÙNG LÀNH – kỳ vọng KHÔNG khớp", size=34, bold=True, fill=GREEN_LINE)
    for i, t in enumerate(["echo '…/dev/tcp…' (không redirect)", "nc host port (không -e)", "python in chuỗi (không shell)",
                            "curl -o file (không pipe)", "git status / systemctl restart nginx"]):
        d.box(1350, 430 + i * 92, 850, 76, t, fill=GREEN, outline=GREEN_LINE, size=29, bold_first=False)
    d.text(625, 985, "5/5 khớp đúng luật", size=33, bold=True, fill=RED_LINE)
    d.text(1775, 985, "6/6 không báo nhầm (0 FP)", size=33, bold=True, fill=GREEN_LINE)
    d.text(1200, 1140, "11 ca TC-EP-01..11 → 11/11 PASS. Vùng lành có cả chuỗi 'gần giống' để thử đánh lừa.",
           size=31, italic=True, fill=MUTED)
    d.save("04-phan-vung-tuong-duong.png")


# ========================================================================
# 5. LUỒNG KIỂM THỬ API
# ========================================================================
def d_apiflow():
    d = Diagram("LUỒNG KIỂM THỬ API (Postman/Newman)", "Đăng ký thiết bị để lấy token, rồi gửi telemetry; kiểm cả nhánh lỗi")
    d.box(120, 560, 420, 160, ["POST /devices/register", "payload hợp lệ"], fill=BLUE, size=30, width_chars=24)
    d.box(720, 560, 420, 160, ["POST /telemetry/events", "Bearer token hợp lệ"], fill=BLUE, size=30, width_chars=24)
    d.box(1320, 560, 360, 160, ["Chấp nhận", "202 Accepted"], fill=GREEN, size=31)
    d.arrow(540, 640, 720, 640, label="201 + token")
    d.arrow(1140, 640, 1320, 640, label="OK")
    # nhánh lỗi
    d.box(720, 300, 420, 150, ["Token sai / thiếu", "→ 401 Unauthorized"], fill=RED, size=29, width_chars=26)
    d.box(720, 850, 420, 150, ["pid âm / lô > 100", "→ 422 Unprocessable"], fill=ORANGE, size=29, width_chars=26)
    d.arrow(930, 560, 930, 450, color=RED_LINE)
    d.arrow(930, 720, 930, 850, color=ORANGE_LINE)
    d.box(1850, 520, 420, 240, ["8 request", "12 assertion", "0 fail", "TB 26 ms"], fill=PURPLE, size=33, width_chars=18)
    d.arrow(1680, 640, 1850, 640)
    d.text(1200, 1160, "Chạy thật bằng Newman trên API FastAPI + PostgreSQL đang chạy (TC-API-01..08)",
           size=31, italic=True, fill=MUTED)
    d.save("05-luong-api.png")


# ========================================================================
# 6. KIM TỰ THÁP KIỂM THỬ
# ========================================================================
def d_pyramid():
    d = Diagram("KIM TỰ THÁP KIỂM THỬ AEGISX", "Nhiều kiểm thử đơn vị ở đáy, ít kiểm thử hệ thống ở đỉnh")
    cx, top, bottom = 1200, 230, 1050
    levels = [
        ("Hệ thống / Chấp nhận — CLI + demo chặn", PURPLE, PURPLE_LINE),
        ("Tích hợp — API + PostgreSQL (79 ca)", ORANGE, ORANGE_LINE),
        ("Đơn vị — engine, luật, API (1.124 + 36)", BLUE, BLUE_LINE),
    ]
    n = len(levels)
    H = (bottom - top) / n
    for i, (t, fc, oc) in enumerate(levels):
        yt, yb = top + i * H, top + (i + 1) * H
        half_t = 130 + (i) * 360
        half_b = 130 + (i + 1) * 360
        d.draw.polygon([(cx - half_t, yt), (cx + half_t, yt), (cx + half_b, yb), (cx - half_b, yb)], fill=fc, outline=oc)
        d.draw.line([(cx - half_t, yt), (cx + half_t, yt), (cx + half_b, yb), (cx - half_b, yb), (cx - half_t, yt)], fill=oc, width=4)
        d.text(cx, (yt + yb) / 2, t, size=32, bold=True)
    d.text(cx, 1160, "Số lượng ca tăng dần xuống đáy; chi phí và tốc độ chạy giảm dần", size=31, italic=True, fill=MUTED)
    d.save("06-kim-tu-thap.png")


# ========================================================================
# 7. BIỂU ĐỒ KẾT QUẢ PASS/FAIL
# ========================================================================
def _bars(d, data, *, base_y=1020, max_h=640, x0=360, bw=300, gap=180, maxval=None, unit="", fmt=None):
    maxval = maxval or max(v for _, v in data)
    for i, (label, v) in enumerate(data):
        x = x0 + i * (bw + gap)
        h = int(max_h * v / maxval) if maxval else 0
        d.draw.rectangle((x, base_y - h, x + bw, base_y), fill=BLUE, outline=BLUE_LINE, width=4)
        d.text(x + bw // 2, base_y - h - 42, (fmt(v) if fmt else f"{v}{unit}"), size=34, bold=True, fill=NAVY)
        d.multiline(x + bw // 2, base_y + 70, label, width_chars=16, size=29)
    d.draw.line((x0 - 60, base_y, x0 + len(data) * (bw + gap) - gap + 60, base_y), fill=INK, width=4)


def d_results():
    d = Diagram("KẾT QUẢ KIỂM THỬ THEO NHÓM", "44 ca thiết kế đều PASS — tất cả cột đạt 100%")
    data = [("BVA\nSeverity", 14), ("Decision\nTable", 11), ("Equivalence\nRules", 11), ("API\nPostman", 8)]
    _bars(d, data, maxval=16)
    d.text(1200, 1200, "Tổng 44/44 PASS = 100%  (dữ liệu: engine-testcases.json + newman-run.json)",
           size=32, bold=True, fill=GREEN_LINE)
    d.save("07-ketqua-pass-fail.png")


# ========================================================================
# 8. ĐỘ BAO PHỦ MÃ
# ========================================================================
def d_coverage():
    d = Diagram("ĐỘ BAO PHỦ MÃ THEO MODULE", "Đo bằng pytest-cov; hai module quyết định an ninh đạt 100%")
    data = [("severity", 100), ("behavior\nrisk", 100), ("command\nline", 91), ("scan", 82),
            ("notify", 76), ("TỔNG\naegisx_api", 84)]
    base_y, max_h, x0, bw, gap = 1000, 620, 230, 240, 110
    for i, (label, v) in enumerate(data):
        x = x0 + i * (bw + gap)
        h = int(max_h * v / 100)
        col = GREEN if v >= 90 else (ORANGE if v >= 80 else YELLOW)
        colo = GREEN_LINE if v >= 90 else (ORANGE_LINE if v >= 80 else YELLOW_LINE)
        d.draw.rectangle((x, base_y - h, x + bw, base_y), fill=col, outline=colo, width=4)
        d.text(x + bw // 2, base_y - h - 40, f"{v}%", size=33, bold=True, fill=NAVY)
        d.multiline(x + bw // 2, base_y + 70, label.replace("\n", " "), width_chars=12, size=28)
    d.draw.line((x0 - 50, base_y, x0 + len(data) * (bw + gap) - gap + 50, base_y), fill=INK, width=4)
    # đường mục tiêu 90%
    ygoal = base_y - int(max_h * 90 / 100)
    d.arrow(x0 - 50, ygoal, x0 + len(data) * (bw + gap) - gap + 50, ygoal, dashed=True, color=RED_LINE)
    d.text(x0 + len(data) * (bw + gap) - gap, ygoal - 35, "mục tiêu 90% (module lõi)", size=26, italic=True, fill=RED_LINE, anchor="rm")
    d.text(1200, 1200, "Phần thấp (scan_watch 29%) là mã fanotify cần root — kiểm bằng demo thủ công",
           size=30, italic=True, fill=MUTED)
    d.save("08-do-bao-phu.png")


if __name__ == "__main__":
    d_process(); d_vmodel(); d_bva(); d_equiv(); d_apiflow(); d_pyramid(); d_results(); d_coverage()
    print("Đã sinh 8 sơ đồ vào", OUT)
