"""Tiny SVG diagram kit: consistent boxes/arrows/text for the AegisX report."""

PALETTE = {
    "ink": "#1A1A1A", "accent": "#1F4E79", "line": "#4A4A4A", "muted": "#5A5A5A",
    "blue_f": "#EAF2FB", "blue_s": "#1F4E79",
    "green_f": "#E7F4E9", "green_s": "#2E7D32",
    "orange_f": "#FFF2E2", "orange_s": "#D2691E",
    "purple_f": "#F3E9F7", "purple_s": "#7A3E99",
    "red_f": "#FDEBEB", "red_s": "#C0392B",
    "gray_f": "#EEF0F3", "gray_s": "#8A8A8A",
    "yellow_f": "#FFF7DD", "yellow_s": "#C79A0A",
}
F = "Arial, Helvetica, sans-serif"


class SVG:
    def __init__(self, w, h, title=None):
        self.w, self.h = w, h
        self.parts = []
        self.title = title

    def _esc(self, s):
        return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))

    def rect(self, x, y, w, h, fill="#fff", stroke=PALETTE["line"], rx=8, sw=1.6, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.parts.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def box(self, x, y, w, h, lines, fill="#fff", stroke=None, fs=15, bold_first=True,
            tcol=None, rx=8, sw=1.6):
        stroke = stroke or PALETTE["line"]
        tcol = tcol or PALETTE["ink"]
        self.rect(x, y, w, h, fill, stroke, rx, sw)
        if isinstance(lines, str):
            lines = [lines]
        total = len(lines)
        cy = y + h / 2 - (total - 1) * (fs + 4) / 2
        for i, ln in enumerate(lines):
            b = "bold" if (bold_first and i == 0) else "normal"
            self.parts.append(
                f'<text x="{x + w/2}" y="{cy + i*(fs+4)}" font-family="{F}" '
                f'font-size="{fs}" font-weight="{b}" fill="{tcol}" '
                f'text-anchor="middle" dominant-baseline="middle">{self._esc(ln)}</text>')

    def text(self, x, y, s, fs=14, col=None, anchor="middle", bold=False, italic=False):
        col = col or PALETTE["ink"]
        st = ' font-style="italic"' if italic else ""
        fw = "bold" if bold else "normal"
        self.parts.append(
            f'<text x="{x}" y="{y}" font-family="{F}" font-size="{fs}" font-weight="{fw}"'
            f'{st} fill="{col}" text-anchor="{anchor}" dominant-baseline="middle">'
            f'{self._esc(s)}</text>')

    def line(self, x1, y1, x2, y2, col=None, sw=1.8, dash=None, arrow=True, arrow2=False):
        col = col or PALETTE["line"]
        d = f' stroke-dasharray="{dash}"' if dash else ""
        me = ' marker-end="url(#arrow)"' if arrow else ""
        ms = ' marker-start="url(#arrowS)"' if arrow2 else ""
        self.parts.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{col}" '
            f'stroke-width="{sw}"{d}{me}{ms}/>')

    def path(self, d, col=None, sw=1.8, dash=None, arrow=True):
        col = col or PALETTE["line"]
        da = f' stroke-dasharray="{dash}"' if dash else ""
        me = ' marker-end="url(#arrow)"' if arrow else ""
        self.parts.append(
            f'<path d="{d}" fill="none" stroke="{col}" stroke-width="{sw}"{da}{me}/>')

    def elbow(self, x1, y1, x2, y2, col=None, sw=1.8, arrow=True, dash=None):
        midx = (x1 + x2) / 2
        self.path(f"M{x1},{y1} H{midx} V{y2} H{x2}", col, sw, dash, arrow)

    def lbl(self, x, y, s, fs=12.5, col=None, bg="#ffffff"):
        col = col or PALETTE["muted"]
        wpx = max(16, len(s) * fs * 0.56)
        self.parts.append(
            f'<rect x="{x-wpx/2}" y="{y-fs/2-3}" width="{wpx}" height="{fs+6}" '
            f'fill="{bg}" opacity="0.92"/>')
        self.text(x, y, s, fs, col)

    def group(self, x, y, w, h, title, fill="#FBFCFE", stroke=None):
        stroke = stroke or PALETTE["gray_s"]
        self.rect(x, y, w, h, fill, stroke, rx=10, sw=1.4, dash="5 4")
        self.parts.append(
            f'<text x="{x+12}" y="{y+18}" font-family="{F}" font-size="13" '
            f'font-weight="bold" fill="{PALETTE["muted"]}">{self._esc(title)}</text>')

    def render(self):
        defs = (
            '<defs>'
            '<marker id="arrow" markerWidth="10" markerHeight="10" refX="7.5" refY="3" '
            'orient="auto"><path d="M0,0 L7.5,3 L0,6 Z" fill="#4A4A4A"/></marker>'
            '<marker id="arrowS" markerWidth="10" markerHeight="10" refX="0.5" refY="3" '
            'orient="auto"><path d="M7.5,0 L0,3 L7.5,6 Z" fill="#4A4A4A"/></marker>'
            '</defs>')
        body = "\n".join(self.parts)
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" '
                f'height="{self.h}" viewBox="0 0 {self.w} {self.h}">'
                f'<rect width="{self.w}" height="{self.h}" fill="#ffffff"/>'
                f'{defs}\n{body}\n</svg>')

    def save(self, path):
        with open(path, "w", encoding="utf-8") as f:
            f.write(self.render())
