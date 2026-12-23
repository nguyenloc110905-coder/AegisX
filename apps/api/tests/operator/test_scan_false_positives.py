"""False positives measured on a real ~/Downloads folder (716 files, 2026-12-24), each
pinned as a regression, next to the real threat each rule must still catch."""

from __future__ import annotations

import io
import zipfile
import zlib

from aegisx_api.detection.defaults import create_default_engine
from aegisx_api.operator.scan import scan_bytes

ENGINE = create_default_engine()
PNG = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00"
       b"\x00\x1f\x15\xc4\x89\x00\x00\x00\x00IEND\xaeB`\x82")


def _ids(data: bytes, path: str) -> dict[str, int]:
    return {h.rule_id: h.score for h in scan_bytes(data, path, engine=ENGINE).hits}


def _pdf(*objects: bytes) -> bytes:
    return b"%PDF-1.7\n" + b"\n".join(objects) + b"\n%%EOF\n"


# ---- PDF: names, not substrings; object syntax, not compressed bytes ----
def test_font_subset_names_are_not_auto_actions() -> None:
    data = _pdf(b"5 0 obj << /Type /Font /BaseFont /AAAAAB+Calibri >> endobj",
                b"6 0 obj << /FontName /AAAAAP+SymbolMT >> endobj")
    assert scan_bytes(data, "/d/lab.pdf", engine=ENGINE).score < 60


def test_bytes_inside_a_compressed_stream_are_not_pdf_names() -> None:
    noise = b"x\x9c\x01/JS /AA /JavaScript\x00\xff"  # what deflate data can contain
    data = _pdf(b"7 0 obj << /Length 22 /Filter /FlateDecode >>\nstream\n" + noise +
                b"\nendstream endobj")
    assert scan_bytes(data, "/d/book.pdf", engine=ENGINE).score < 60


def test_open_action_alone_is_context() -> None:
    data = _pdf(b"1 0 obj << /Type /Catalog /OpenAction [3 0 R /Fit] >> endobj")
    assert scan_bytes(data, "/d/report.pdf", engine=ENGINE).score < 60


def test_real_pdf_javascript_is_still_found_even_in_an_object_stream() -> None:
    plain = _pdf(b"1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj")
    assert _ids(plain, "/d/a.pdf")["PDF/JavaScript"] == 70
    hidden = zlib.compress(b"9 0 obj << /S /JavaScript /JS (this.exportDataObject()) >> endobj")
    objstm = _pdf(b"8 0 obj << /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode >>\nstream\n" +
                  hidden + b"\nendstream endobj")
    assert scan_bytes(objstm, "/d/b.pdf", engine=ENGINE).score >= 70
    launch = _pdf(b"1 0 obj << /OpenAction << /S /Launch /F (cmd.exe) >> >> endobj")
    assert _ids(launch, "/d/c.pdf")["PDF/Launch"] == 75


# ---- embedded program signatures: media files only ----
def test_archives_and_text_may_contain_shebangs() -> None:
    asar = b"\x04\x00\x00\x00" + b"\x00" * 64 + b"#!/usr/bin/env node\nconsole.log(1)\n"
    assert "EMBEDDED_EXECUTABLE" not in _ids(asar, "/d/Antigravity/resources/app.asar")
    notes = b"How to install:\n\n    #!/bin/bash\n    echo hello\n"
    assert "EMBEDDED_EXECUTABLE" not in _ids(notes, "/d/README.md")


def test_script_hidden_in_an_image_is_still_found() -> None:
    assert "EMBEDDED_EXECUTABLE" in _ids(PNG + b"#!/bin/sh\necho hi\n", "/d/cat.png")


# ---- archives and saved web pages ----
def test_windows_programs_inside_a_zip_do_not_interrupt() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("TLauncher.exe", b"MZ")
    assert scan_bytes(buf.getvalue(), "/d/TLauncher.zip", engine=ENGINE).score < 60


def test_saved_web_page_is_context_but_smuggling_stands_out() -> None:
    page = b"<!doctype html><html><body onload='x()'><script src=a.js></script></body></html>"
    assert scan_bytes(page, "/d/page.html", engine=ENGINE).score < 60
    smuggle = page + b"<script>var b=atob('UEsDBA==');eval(b)</script>"
    assert scan_bytes(smuggle, "/d/invoice.html", engine=ENGINE).score >= 60
