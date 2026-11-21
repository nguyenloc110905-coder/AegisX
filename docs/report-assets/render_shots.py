#!/usr/bin/env python3
"""Render captured CLI text into terminal-style PNG 'screenshots' for the report."""
import re
import sys
from PIL import Image, ImageDraw, ImageFont

MONO = "/usr/share/fonts/urw-base35/NimbusMonoPS-Regular.otf"
MONOB = "/usr/share/fonts/urw-base35/NimbusMonoPS-Bold.otf"
FS = 17
PAD = 20
BAR = 34
LINE = FS + 7
BG = (24, 26, 33)
BARBG = (45, 48, 58)
FG = (222, 226, 233)
DIM = (140, 146, 158)

COLORS = [
    (re.compile(r"CRITICAL"), (255, 94, 94), True),
    (re.compile(r"HIGH"), (209, 126, 255), True),
    (re.compile(r"MEDIUM"), (240, 196, 92), False),
    (re.compile(r"⚑ ATTACK SEQUENCE|⚑ Incident"), (255, 110, 110), True),
    (re.compile(r"recall=|fp_rate=|OVERALL"), (120, 200, 160), True),
    (re.compile(r"⚠"), (240, 196, 92), False),
    (re.compile(r"●"), (240, 170, 90), False),
]


def line_color(text):
    for pat, col, _b in COLORS:
        if pat.search(text):
            return col
    if text.strip().startswith(("sha256", "chain:", "profile:", "---")):
        return DIM
    return FG


def render(txtfile, outfile, title):
    lines = open(txtfile, encoding="utf-8").read().rstrip("\n").split("\n")
    lines = [ln.replace("\t", "    ") for ln in lines]
    font = ImageFont.truetype(MONO, FS)
    fontb = ImageFont.truetype(MONOB, FS)
    tbar = ImageFont.truetype(MONOB, FS - 2)
    maxw = max((font.getlength(ln) for ln in lines), default=400)
    W = int(maxw) + 2 * PAD
    W = max(W, 560)
    H = BAR + 2 * PAD + LINE * len(lines)
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    # title bar
    d.rectangle([0, 0, W, BAR], fill=BARBG)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([14 + i * 22, 11, 26 + i * 22, 23], fill=c)
    d.text((W / 2, BAR / 2), title, font=tbar, fill=(205, 210, 220), anchor="mm")
    # body
    y = BAR + PAD
    for ln in lines:
        col = line_color(ln)
        bold = any(p.search(ln) and b for p, _c, b in COLORS)
        d.text((PAD, y), ln, font=(fontb if bold else font), fill=col)
        y += LINE
    img.save(outfile)
    print("wrote", outfile, img.size)


if __name__ == "__main__":
    base = sys.argv[1]
    render(f"{base}/scan.txt", f"{base}/shot_scan.png", "aegisx scan ~/Downloads/dropper.sh")
    render(f"{base}/live.txt", f"{base}/shot_live.png", "aegisx live --demo")
    render(f"{base}/sequence.txt", f"{base}/shot_sequence.png", "aegisx live — attack sequence")
    render(f"{base}/measure.txt", f"{base}/shot_measure.png",
           "measure.py --runs 100  (kết quả đo)")
