"""Static pre-execution file inspection: know what a file does before it runs.

The behavior engine detects an action after a process performs it. This scanner
works one step earlier — on a file at rest (e.g. just downloaded) — by reading it
without executing anything and asking the SAME detection rules what commands it
would run if launched. For a script that is literal; for an ELF it runs the rules
over embedded strings. It adds purely static signals (type, entropy/packing,
SHA-256, suspicious strings) and scores on the existing severity bands.

It only reads bytes. It never executes, loads, or runs the file.
"""

from __future__ import annotations

import argparse
import hashlib
import math
import re
import shlex
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import uuid4

from aegisx_api.detection.defaults import create_default_engine
from aegisx_api.detection.engine import DetectionEngine
from aegisx_api.detection.severity import severity_for_score
from aegisx_api.detection.types import DetectionResult
from aegisx_api.operator.live import command_event
from aegisx_api.operator.notify import AlertNotifier

MAX_READ_BYTES = 16 * 1024 * 1024  # bound: never pull an unbounded file into memory
MAX_LINES = 20000  # bound candidate commands from a huge script/binary
MAX_STRINGS = 20000
# shlex builds each token by string concatenation (O(n²) in the token length): one
# multi-MB minified line used to pin a CPU for over an hour and hang the scanner. A
# real command is short, so only command-sized pieces are tokenized, and the whole
# file gets a bounded budget of candidate commands for the engine.
MAX_COMMAND_CHARS = 4096
MAX_CANDIDATES = 20000  # ~270 µs each through the engine → worst case ≈ 5 s per file
_PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")
# Split a line into independent sub-commands for direct-command rules. Pipes stay
# intact, and so does '&' inside a redirection ('>&', '&>', '0>&1', '|&'); a lone '&'
# ends a background command, so `true & nc -e /bin/sh …` is two commands.
_SUBCMD = re.compile(r";|&&|\|\||\n|(?<![<>&|])&(?![&>])")
# Binary prefilter: an embedded string can only match a command rule if it names one
# of the commands those rules inspect, so only such strings are scored. A large ELF
# carries >100k printable runs; without this one binary takes ~20 s to scan.
_BINARY_COMMAND_HINT = re.compile(
    r"(?:^|[\s/;|&(`'\"])(?:ba|da|z|k)?sh\b|\b(?:curl|wget|nc|ncat|netcat|socat|python[0-9.]*|"
    r"perl|php|ruby|base64|chmod|chattr|setenforce|auditctl|ufw|ip6?tables|systemctl|service|"
    r"useradd|usermod|dd|rm|shred|truncate|unlink|kill|killall|pkill|tee|echo|printf|unset|"
    r"xmrig|minerd|cpuminer|cgminer|bfgminer|t-rex|history)\b|/dev/(?:tcp|udp)/|stratum\+|"
    r"authorized_keys|HISTFILE"
)
# Keywords that can start a statement without being its command.
_SHELL_KEYWORD_PREFIX = re.compile(
    r"^(?:(?:do|then|else|elif|if|while|until|time|exec|!|\{|\()\s+)+"
)
# Shell syntax that only a `bash -c` payload form lets the pipe/redirect rules see.
_SHELL_SYNTAX = re.compile(r"[|<>`]|\$\(|HISTFILE|\bhistory\b")
_ENTROPY_PACKED = 7.2  # bits/byte; above this the body is likely compressed/packed

_SEV_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class RuleHit:
    rule_id: str
    score: int
    severity: str
    line: str  # the offending source line (truncated), for human review


@dataclass
class ScanReport:
    path: str
    size: int
    file_type: str
    sha256: str
    entropy: float
    packed: bool
    hits: list[RuleHit] = field(default_factory=list)
    static_flags: list[str] = field(default_factory=list)
    revealed: list[tuple[str, str]] = field(default_factory=list)  # (source, text)

    @property
    def score(self) -> int:
        return max((h.score for h in self.hits), default=0)

    @property
    def severity(self) -> str:
        return severity_for_score(self.score) if self.hits else "informational"


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _file_type(data: bytes) -> str:
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"#!":
        return "script"
    try:
        data.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def _candidate_argvs(line: str, limit: int = MAX_CANDIDATES) -> list[list[str]]:
    """Every (executable-agreeing) argv a line could launch, for engine scoring.

    At most ``limit`` are produced. A line longer than a command (minified code) is
    handled as a list of statements: only those naming a command the rules inspect
    are kept, and one with shell syntax is also offered in its ``bash -c`` form so
    pipe/redirect rules still see a payload buried mid-line.
    """
    line = line.strip()
    if not line or line.startswith("#") or limit <= 0:
        return []
    long_line = len(line) > MAX_COMMAND_CHARS
    out: list[list[str]] = []
    # Whole line as a shell -c payload: catches pipe/redirect rules
    # (download|sh, decode|bash, bash -i >& /dev/tcp, history disable).
    out.append(["bash", "-c", line[:MAX_COMMAND_CHARS]])
    # Whole line tokenized: unwraps an explicit `bash -c "…"` (e.g. a .desktop
    # Exec= value) into the real command so shell/socket rules can match it.
    if not long_line:
        try:
            whole = shlex.split(line)
            if whole and len(whole) <= 64:
                out.append(whole)
        except ValueError:
            pass
    # Each separator-split sub-command, tokenized: catches direct-command rules
    # (setenforce, useradd, chattr, chmod, dd, rm, auditctl, ufw, nc, socat, xmrig).
    pieces = _SUBCMD.split(line)
    for piece in pieces:
        if len(out) >= limit:
            break
        # `while :; do bash -i >& /dev/tcp/…; done` splits into "do bash -i …": the
        # leading shell keyword hid the real command from every rule.
        piece = _SHELL_KEYWORD_PREFIX.sub("", piece.strip())
        if not piece or len(piece) > MAX_COMMAND_CHARS:
            continue
        if long_line and not _BINARY_COMMAND_HINT.search(piece):
            continue
        if (long_line or len(pieces) > 1) and _SHELL_SYNTAX.search(piece):
            out.append(["bash", "-c", piece])  # pipe/redirect rules see the statement
        try:
            toks = shlex.split(piece)
        except ValueError:
            continue
        if toks and len(toks) <= 64:
            out.append(toks)
    return out[:limit]


def _executable_for(argv: list[str]) -> str:
    arg0 = argv[0]
    if arg0.startswith("/") and 1 < len(arg0) <= 4096:
        return arg0
    return "/usr/bin/" + arg0.rsplit("/", 1)[-1]


def _scan_lines(engine: DetectionEngine, lines: list[str]) -> dict[str, RuleHit]:
    hits: dict[str, RuleHit] = {}
    started = datetime.now(UTC)
    budget = MAX_CANDIDATES
    seen: set[tuple[str, ...]] = set()  # repeated text costs neither time nor budget
    for line in dict.fromkeys(line.strip() for line in lines[:MAX_LINES]):
        if budget <= 0:
            break
        candidates = _candidate_argvs(line, budget)
        budget -= len(candidates)
        for argv in candidates:
            if tuple(argv) in seen:
                continue
            seen.add(tuple(argv))
            try:
                event = command_event(
                    argv, _executable_for(argv), pid=1, ppid=1, uid=0, started_at=started
                )
            except (ValueError, IndexError):
                continue
            for result in engine.evaluate(event):
                prev = hits.get(result.rule_id)
                if prev is None or result.score_contribution > prev.score:
                    hits[result.rule_id] = RuleHit(
                        rule_id=result.rule_id,
                        score=result.score_contribution,
                        severity=result.severity,
                        line=line.strip()[:120],
                    )
    return hits


_EXT_MAGIC = {  # declared extension -> expected leading magic bytes
    "png": (b"\x89PNG",), "jpg": (b"\xff\xd8\xff",), "jpeg": (b"\xff\xd8\xff",),
    "gif": (b"GIF87a", b"GIF89a"), "pdf": (b"%PDF",), "svg": (b"<", b"\xef\xbb\xbf<"),
    "bmp": (b"BM",), "webp": (b"RIFF",), "ico": (b"\x00\x00\x01\x00",),
}
_EXEC_SIGS = (  # multi-byte signatures of a payload hiding inside a data container
    (b"\x7fELF", "ELF executable"),
    (b"#!/bin/", "shell shebang"), (b"#!/usr/bin/", "interpreter shebang"),
    (b"<?php", "PHP code"), (b"PK\x03\x04", "embedded ZIP archive"),
)  # 2-byte MZ is too short to search for safely; it is checked only at offset 0


def _active_content_hits(data: bytes, path: str, ftype: str) -> list[RuleHit]:
    """Hidden/active content that a 'harmless' file (png/svg/pdf) should not carry."""
    hits: list[RuleHit] = []

    def add(rule_id: str, score: int, note: str) -> None:
        hits.append(RuleHit(rule_id, score, severity_for_score(score), note[:120]))

    ext = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""

    # 1) Extension lies about the content (a .png that is really an ELF/script).
    if ext in _EXT_MAGIC and not any(data.startswith(m) for m in _EXT_MAGIC[ext]):
        if data[:4] == b"\x7fELF" or data[:2] == b"#!" or data[:2] == b"MZ":
            add("FILE_TYPE_MISMATCH", 70, f".{ext} extension but content is executable/script")

    # 2) Executable/script signature embedded past the start (polyglot payload). Only
    #    meaningful for a media/document file: archives (asar, tar, iso), programs and
    #    plain text carry scripts and shebangs legitimately (measured: an extracted
    #    Electron app.asar in ~/Downloads was the false positive).
    if _is_media(data, ext):
        for sig, label in _EXEC_SIGS:
            at = data.find(sig)
            if at > 0:
                add("EMBEDDED_EXECUTABLE", 60, f"{label} embedded at offset {at}")
                break

    # 3) Data appended after an image's logical end (classic image polyglot).
    if data[:4] == b"\x89PNG":
        end = data.rfind(b"IEND\xae\x42\x60\x82")
        if end != -1 and len(data) - (end + 8) > 16:
            add("IMAGE_TRAILING_DATA", 60, f"{len(data) - (end + 8)} bytes appended after PNG IEND")
    elif data[:3] == b"\xff\xd8\xff":
        end = data.rfind(b"\xff\xd9")
        if end != -1 and len(data) - (end + 2) > 16:
            add("IMAGE_TRAILING_DATA", 60, f"{len(data) - (end + 2)} bytes appended after JPEG EOI")

    # 4) SVG/XML active content (script/event handlers run when the image renders).
    if b"<svg" in data[:4096].lower() or ext == "svg":
        low = data.lower()
        if b"<script" in low:
            add("SVG_EMBEDDED_SCRIPT", 70, "<script> inside SVG")
        if re.search(rb"\son\w+\s*=", low):
            add("SVG_EVENT_HANDLER", 60, "inline on*= event handler in SVG")
        if b"javascript:" in low or b"<foreignobject" in low:
            add("SVG_ACTIVE_CONTENT", 60, "javascript: URI / foreignObject in SVG")

    # 5) PDF active/launch content.
    if data[:5] == b"%PDF-":
        # Whole PDF *names* only, outside compressed stream bytes: a substring search
        # matched font subsets ("/AAAAAB+Calibri") and random bytes inside deflate data,
        # flagging most ordinary PDFs (measured on a real Downloads folder).
        objects = _pdf_object_text(data)
        for token, score, note in (
            (b"Launch", 75, "/Launch action (runs a program)"),
            (b"JavaScript", 70, "/JavaScript"), (b"JS", 70, "/JS code"),
            (b"EmbeddedFiles?", 50, "/EmbeddedFile"),
            # Context only: forms use /AA, and /OpenAction usually just opens page 1.
            (b"AA", 40, "/AA auto-action"), (b"URI", 40, "/URI link"),
            (b"OpenAction", 30, "/OpenAction (action on open)"),
        ):
            if re.search(rb"/" + token + _PDF_NAME_END, objects):
                name = token.decode().removesuffix("s?")
                add(f"PDF/{name}", score, note)

    # 6) GIF data appended after the trailer (0x3B) — polyglot.
    if data[:6] in (b"GIF87a", b"GIF89a"):
        end = data.rfind(b"\x3b")
        if end != -1 and len(data) - (end + 1) > 16:
            add("IMAGE_TRAILING_DATA", 60, f"{len(data) - (end + 1)} bytes appended after GIF end")

    # 7) HTML active content (scripts/handlers/iframes run when the page opens).
    low = data[:65536].lower()
    if b"<html" in low or b"<!doctype html" in low or ext in ("html", "htm"):
        # Every saved web page has scripts, frames and handlers: context, not alarm.
        # Obfuscation (eval/atob/document.write: HTML smuggling) is what stands out.
        if b"<script" in low:
            add("HTML_SCRIPT", 40, "<script> in HTML")
        if b"<iframe" in low:
            add("HTML_IFRAME", 40, "<iframe> in HTML")
        if re.search(rb"\son\w+\s*=", low):
            add("HTML_EVENT_HANDLER", 40, "inline on*= event handler in HTML")
        if re.search(rb"eval\s*\(|atob\s*\(|document\.write|unescape\s*\(", low):
            add("HTML_OBFUSCATION", 60, "eval/atob/document.write — obfuscated JavaScript")

    # 8) RTF embedded OLE object (classic exploit/malware delivery).
    if data[:5] == b"{\\rtf":
        if re.search(rb"\\obj(data|emb|update)|\\object", data):
            add("RTF_EMBEDDED_OBJECT", 60, "embedded OLE object in RTF (\\objdata)")

    # 9) ZIP / Office / OpenDocument: macros and embedded executables.
    if data[:4] == b"PK\x03\x04":
        hits.extend(_zip_hits(data))

    return hits


_MEDIA_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"BM", b"RIFF",
                b"\x00\x00\x01\x00", b"%PDF")
_PDF_NAME_END = rb"(?=[\s/<>\[\]()%{}]|$)"
_PDF_STREAM = re.compile(rb"stream\r?\n(.*?)endstream", re.S)
_PDF_MAX_INFLATE = 8 * 1024 * 1024


def _is_media(data: bytes, ext: str) -> bool:
    """A file that is (or claims to be) an image or document, not a program/archive."""
    return ext in _EXT_MAGIC or any(data.startswith(m) for m in _MEDIA_MAGIC)


def _pdf_object_text(data: bytes) -> bytes:
    """PDF object syntax with stream bodies removed, plus the inflated contents of
    object streams (/ObjStm), where /JavaScript is often hidden. Bounded."""
    import zlib

    pieces: list[bytes] = []
    inflated = 0
    last = 0
    for match in _PDF_STREAM.finditer(data):
        head = data[last : match.start()]
        pieces.append(head)
        last = match.end()
        if b"/ObjStm" in head[-512:] and inflated < _PDF_MAX_INFLATE:
            try:
                body = zlib.decompressobj().decompress(match.group(1), _PDF_MAX_INFLATE - inflated)
            except zlib.error:
                continue
            inflated += len(body)
            pieces.append(body)
    pieces.append(data[last:])
    return b"\n".join(pieces)


_ARCHIVE_EXEC_EXT = (".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".jar", ".dll", ".hta")


def _zip_hits(data: bytes) -> list[RuleHit]:
    import io
    import zipfile

    out: list[RuleHit] = []

    def add(rule_id: str, score: int, note: str) -> None:
        out.append(RuleHit(rule_id, score, severity_for_score(score), note[:120]))

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:  # reads structure only, no extraction
            names = zf.namelist()
    except (zipfile.BadZipFile, OSError, EOFError):
        return out
    lower = [n.lower() for n in names]
    if any(n.endswith("vbaproject.bin") for n in lower):
        add("OFFICE_MACRO", 75, "VBA macro (vbaProject.bin) inside Office document")
    if any("/macros/" in n or n.startswith("basic/") or "/basic/" in n for n in lower):
        add("OFFICE_MACRO", 70, "macro/Basic script directory inside document")
    for n in lower:
        if n.endswith(_ARCHIVE_EXEC_EXT):
            # Windows/Java programs inside an archive do not run on this Linux host by
            # themselves (and software zips are full of them): context, not alarm.
            add("EMBEDDED_EXECUTABLE", 45, f"executable entry inside archive: {n}")
            break
    return out


# Format-structure strings that are NOT a hidden human message.
_META_NOISE = frozenset({
    "JFIF", "Exif", "ICC_PROFILE", "Photoshop 3.0", "8BIM", "Adobe", "lcms",
    "http://ns.adobe.com", "XML", "mntrRGB XYZ", "acspMSFT", "sRGB", "desc",
})


def _is_message(text: str) -> bool:
    """A readable run that looks like a human message/URL/path, not format noise."""
    text = text.strip()
    if len(text) < 5 or text in _META_NOISE:
        return False
    if any(text.startswith(n) or (n in text and len(text) < len(n) + 6) for n in _META_NOISE):
        return False
    words = re.findall(r"[A-Za-z]{2,}", text)
    if len(words) >= 2 and " " in text:
        return True
    return bool(re.search(r"https?://|ftp://|/[A-Za-z0-9_]+/[A-Za-z0-9_]|@\w+\.\w{2,}", text))


def _reveal(data: bytes, ftype: str) -> list[tuple[str, str]]:
    """Surface readable content hidden where an image/binary shouldn't carry text:
    JPEG comments, PNG text chunks, data appended past the image end, and any
    natural-language run inside a binary. Only content literally present as bytes
    (not LSB steganography, which needs decoding)."""
    found: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(source: str, text: str) -> None:
        text = text.strip()
        if text and text not in seen and _is_message(text):
            seen.add(text)
            found.append((source, text[:300]))

    # JPEG comment (COM=FFFE) and APPn text payloads.
    if data[:3] == b"\xff\xd8\xff":
        i = 2
        while i < len(data) - 3 and data[i] == 0xFF:
            marker = data[i + 1]
            if marker == 0xDA:  # start of scan — metadata ends
                break
            length = (data[i + 2] << 8) | data[i + 3]
            seg = data[i + 4 : i + 2 + length]
            if marker == 0xFE:
                add("JPEG comment", seg.decode("utf-8", "replace"))
            elif 0xE0 <= marker <= 0xEF:
                for run in _PRINTABLE.findall(seg):
                    add(f"JPEG APP{marker - 0xE0} metadata", run.decode("latin1"))
            i += 2 + length

    # PNG text chunks (tEXt / iTXt; zTXt is zlib-compressed).
    if data[:4] == b"\x89PNG":
        for tag, raw in _png_chunks(data):
            if tag in (b"tEXt", b"iTXt"):
                add("PNG text chunk", raw.replace(b"\x00", b" ").decode("utf-8", "replace"))
            elif tag == b"zTXt":
                import zlib
                try:
                    body = raw.split(b"\x00", 1)[1][1:]
                    add("PNG compressed text", zlib.decompress(body).decode("utf-8", "replace"))
                except (zlib.error, IndexError):
                    pass

    # GIF comment extension blocks (0x21 0xFE ... sub-blocks until 0x00).
    if data[:6] in (b"GIF87a", b"GIF89a"):
        for m in re.finditer(b"\x21\xfe", data):
            j = m.end()
            buf = bytearray()
            while j < len(data) and data[j] != 0:
                n = data[j]
                buf += data[j + 1 : j + 1 + n]
                j += 1 + n
            add("GIF comment", buf.decode("utf-8", "replace"))

    # Data appended after an image's logical end.
    image_ends = (
        (b"\x89PNG", b"IEND\xae\x42\x60\x82", 8),
        (b"\xff\xd8\xff", b"\xff\xd9", 2),
        (b"GIF8", b"\x3b", 1),
    )
    for magic, end_sig, off in image_ends:
        if data[: len(magic)] == magic:
            at = data.rfind(end_sig)
            if at != -1:
                tail = data[at + off :]
                if tail.strip():
                    add("appended after image end", tail.decode("utf-8", "replace"))

    # ZIP / Office / OpenDocument: reveal the archive comment and what is inside.
    if data[:4] == b"PK\x03\x04":
        import io
        import zipfile
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                if zf.comment.strip():
                    found.append(("ZIP comment", zf.comment.decode("utf-8", "replace")[:300]))
                names = zf.namelist()
        except (zipfile.BadZipFile, OSError, EOFError):
            names = []
        if names:
            listing = ", ".join(names[:15]) + (" …" if len(names) > 15 else "")
            found.append((f"archive contents ({len(names)} entries)", listing[:300]))

    # Generic: natural-language runs inside a binary with no structured text found
    # above (avoids echoing the same message a comment/chunk already surfaced).
    if ftype in ("elf", "binary") and not found:
        for run in _PRINTABLE.findall(data)[:MAX_STRINGS]:
            add("embedded string", run.decode("latin1"))
    return found


def _png_chunks(data: bytes) -> list[tuple[bytes, bytes]]:
    out: list[tuple[bytes, bytes]] = []
    i = 8
    while i + 8 <= len(data):
        length = int.from_bytes(data[i : i + 4], "big")
        tag = data[i + 4 : i + 8]
        if length > len(data):
            break
        out.append((tag, data[i + 8 : i + 8 + length]))
        if tag == b"IEND":
            break
        i += 12 + length
    return out


def scan_file(path: str, *, engine: DetectionEngine | None = None) -> ScanReport:
    with open(path, "rb") as handle:
        data = handle.read(MAX_READ_BYTES)
    return scan_bytes(data, path, engine=engine)


def scan_bytes(data: bytes, path: str, *, engine: DetectionEngine | None = None) -> ScanReport:
    """Scan already-read bytes. Used by on-access blocking, which must read from the
    fanotify event's own open fd rather than re-opening (a re-open would itself raise
    a permission event and deadlock the handler)."""
    engine = engine or create_default_engine()
    size = len(data)
    sha = hashlib.sha256(data).hexdigest()
    ftype = _file_type(data)
    entropy = _entropy(data)
    # High entropy is normal for already-compressed media/archives (jpeg, png,
    # gif, webp, zip, gzip), so "packed/encrypted" only means something for a
    # type where dense bytes are unexpected — e.g. a UPX-packed ELF.
    naturally_dense = any(
        data.startswith(sig)
        for sig in (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"PK\x03\x04", b"\x1f\x8b")
    )
    packed = entropy >= _ENTROPY_PACKED and size > 1024 and not naturally_dense

    if ftype in ("script", "text"):
        text = data.decode("utf-8", "replace")
        lines = text.splitlines()
        # .desktop launcher: the Exec=/TryExec= value is the command it runs.
        if text.lstrip().startswith("[Desktop Entry]") or path.lower().endswith(".desktop"):
            for match in re.finditer(r"(?im)^\s*(?:Try)?Exec\s*=\s*(.+)$", text):
                lines.append(match.group(1).strip())
    else:
        # Binary/ELF: scan embedded printable strings as candidate commands.
        lines = [
            text
            for text in (m.decode("ascii", "replace") for m in _PRINTABLE.findall(data))
            if " " in text.strip() and _BINARY_COMMAND_HINT.search(text)
        ][:MAX_STRINGS]

    hits = _scan_lines(engine, lines)
    # Hidden/active-content findings (polyglots, SVG script, PDF /Launch, …) merge
    # in; a container format carrying active content is itself the finding.
    for finding in _active_content_hits(data, path, ftype):
        prev = hits.get(finding.rule_id)
        if prev is None or finding.score > prev.score:
            hits[finding.rule_id] = finding

    report = ScanReport(
        path=path, size=size, file_type=ftype, sha256=sha,
        entropy=round(entropy, 2), packed=packed, hits=sorted(
            hits.values(), key=lambda h: (-h.score, h.rule_id)
        ),
    )
    if packed:
        report.static_flags.append(
            f"high entropy {entropy:.2f} bits/byte — likely packed/encrypted"
        )
    if ftype == "elf" and b"UPX!" in data:
        report.static_flags.append("UPX packer signature present")
    hay = data if ftype != "elf" else b"\n".join(m for m in _PRINTABLE.findall(data)[:MAX_STRINGS])
    if re.search(rb"stratum\+(tcp|ssl)://", hay):
        report.static_flags.append("mining pool URL (stratum://) in file")
    if re.search(rb"/dev/tcp/", hay):
        report.static_flags.append("/dev/tcp reverse-shell token in file")
    report.revealed = _reveal(data, ftype)
    if (report.revealed and ftype in ("elf", "binary")) or (
        report.revealed and ftype == "text" and data[:3] == b"\xff\xd8\xff"
    ):
        report.static_flags.append(
            f"readable text hidden in a non-text file ({len(report.revealed)} item(s))"
        )
    return report


# ---- presentation / CLI ----

_RESET, _BOLD, _DIM = "\033[0m", "\033[1m", "\033[2m"
_SEV_COLOR = {
    "informational": "\033[90m", "low": "\033[36m", "medium": "\033[33m",
    "high": "\033[35m", "critical": "\033[1;31m",
}


def render(report: ScanReport) -> str:
    sev = report.severity
    color = _SEV_COLOR.get(sev, "")
    head = (
        f"{_BOLD}{color}● {sev.upper()}  score={report.score}{_RESET}  "
        f"{report.path}  {_DIM}[{report.file_type}, {report.size} bytes]{_RESET}"
    )
    lines = [head, f"  {_DIM}sha256={report.sha256}  entropy={report.entropy}{_RESET}"]
    for flag in report.static_flags:
        lines.append(f"  {_SEV_COLOR['high']}⚠ {flag}{_RESET}")
    if report.revealed:
        lines.append(f"  {_BOLD}📄 nội dung đọc được giấu trong file:{_RESET}")
        for source, text in report.revealed:
            lines.append(f"    {_SEV_COLOR['medium']}[{source}]{_RESET} {text}")
    if report.hits:
        lines.append(f"  {_BOLD}rules matched (static):{_RESET}")
        for h in report.hits:
            hc = _SEV_COLOR.get(h.severity, "")
            lines.append(
                f"    {hc}{h.rule_id} score={h.score} {h.severity.upper()}{_RESET}  "
                f"{_DIM}← {h.line}{_RESET}"
            )
    else:
        lines.append(
            f"  {_DIM}no rule matched — nothing dangerous recognized "
            f"(not a clean certificate){_RESET}"
        )
    return "\n".join(lines)


def _to_json(report: ScanReport) -> dict[str, object]:
    return {
        "path": report.path, "file_type": report.file_type, "size": report.size,
        "sha256": report.sha256, "entropy": report.entropy, "packed": report.packed,
        "score": report.score, "severity": report.severity,
        "static_flags": report.static_flags,
        "revealed": [{"source": s, "text": t} for s, t in report.revealed],
        "rules": [
            {"rule_id": h.rule_id, "score": h.score, "severity": h.severity, "line": h.line}
            for h in report.hits
        ],
    }


def add_scan_arguments(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("paths", nargs="+", help="file(s) to inspect statically")
    sub.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    sub.add_argument("--notify", action="store_true", help="popup + alert log on a dangerous file")
    sub.add_argument("--notify-threshold", type=int, default=60)


def run_from_arguments(arguments: argparse.Namespace) -> int:
    import json

    engine = create_default_engine()
    notifier = (
        AlertNotifier(threshold=arguments.notify_threshold)
        if getattr(arguments, "notify", False)
        else None
    )
    worst = 0
    reports = []
    for path in arguments.paths:
        try:
            report = scan_file(path, engine=engine)
        except OSError as error:
            print(f"cannot read {path}: {error}")
            worst = max(worst, 1)
            continue
        reports.append(report)
        worst = max(worst, _SEV_RANK.get(report.severity, 0) if report.hits else 0)
        if not arguments.json:
            print(render(report))
        if notifier is not None and report.hits:
            results = [
                DetectionResult(
                    device_id=uuid4(), source_event_id=uuid4(), rule_id=h.rule_id,
                    timestamp=datetime.now(UTC), severity=h.severity,  # type: ignore[arg-type]
                    score_contribution=h.score, reason="static file scan",
                    evidence_event_ids=(),
                )
                for h in report.hits
            ]
            notifier.notify(0, f"file: {report.path}", results)
    if arguments.json:
        print(json.dumps([_to_json(r) for r in reports], indent=2))
    # exit code reflects worst severity: 0 clean, 2 medium+, 3 high+, 4 critical
    return {0: 0, 1: 0, 2: 2, 3: 3, 4: 4}.get(worst, 0)
