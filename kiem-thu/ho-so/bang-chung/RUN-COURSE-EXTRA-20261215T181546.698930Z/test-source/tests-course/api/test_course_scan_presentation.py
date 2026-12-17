"""Static scanner output contracts on inert synthetic files; nothing is executed."""
import argparse
import hashlib
import io
import json
import zipfile
import pytest
from aegisx_api.operator import scan


def content(kind):
    if kind == "plain":return "course.txt",b"Course demonstration text\n",0
    if kind == "script":return "course.sh",b"#!/bin/sh\necho course\n",0
    if kind == "svg":return "course.svg",b"<svg><script>void(0)</script></svg>",70
    if kind == "binary":return "course.elf",b"\x7fELFUPX!"+bytes(range(256))*8+b" course synthetic embedded message ",0
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w") as archive:
        archive.writestr("vbaProject.bin",b"inert placeholder, no macro")
        archive.writestr("Basic/module.txt",b"inert placeholder")
        archive.comment=b"course archive comment"
    return "course.zip",stream.getvalue(),75


@pytest.mark.parametrize("kind", ["plain","script","svg","binary","archive"])
def test_static_scan_text_json_preserve_evidence_and_limits(tmp_path,kind):
    """Scanner text/JSON retain SHA, size, findings and disclosed text; no match is not a clean certificate."""
    name,data,score=content(kind);path=tmp_path/name;path.write_bytes(data)
    report=scan.scan_file(str(path))
    rendered=scan.render(report);encoded=scan._to_json(report)
    assert report.score == score
    assert encoded["sha256"] == hashlib.sha256(data).hexdigest()
    assert encoded["size"] == len(data) and encoded["path"] == str(path)
    assert str(path) in rendered and "sha256=" in rendered
    if score:
        assert encoded["rules"] and "rules matched" in rendered
    else:
        assert "not a clean certificate" in rendered
    if kind == "binary":assert report.packed and report.static_flags and report.revealed
    if kind == "archive":assert any(source == "ZIP comment" for source,text in report.revealed)


@pytest.mark.parametrize("as_json,notify", [(True,False),(False,False),(True,True)])
def test_scan_cli_parser_and_output_work_without_executing_sample(tmp_path,monkeypatch,capsys,as_json,notify):
    """CLI parses options, renders stable output and delegates notifications only through a fake notifier."""
    path=tmp_path/"sample.svg";path.write_bytes(b"<svg><script>void(0)</script></svg>")
    parser=argparse.ArgumentParser();scan.add_scan_arguments(parser)
    args=parser.parse_args([str(path)]+(["--json"] if as_json else [])+(["--notify"] if notify else []))
    calls=[]
    class FakeNotifier:
        def __init__(self,**kw):pass
        def notify(self,*args):calls.append(args)
    monkeypatch.setattr(scan,"AlertNotifier",FakeNotifier)
    result=scan.run_from_arguments(args);output=capsys.readouterr().out
    assert result == 3
    if as_json:
        body=json.loads(output);assert len(body) == 1 and body[0]["score"] == 70
    else:assert "HIGH" in output and "SVG_EMBEDDED_SCRIPT" in output
    assert len(calls) == (1 if notify else 0)
    assert path.read_bytes() == b"<svg><script>void(0)</script></svg>"


def test_malformed_archive_and_empty_entropy_are_bounded():
    """Malformed archive bytes return no archive evidence; empty input has zero entropy."""
    assert scan._zip_hits(b"PK\x03\x04invalid") == []
    assert scan._entropy(b"") == 0


def test_malformed_shell_and_metadata_do_not_fabricate_readable_evidence():
    """Malformed quoting, truncated JPEG and invalid compressed PNG metadata are bounded and never fabricated."""
    candidates=scan._candidate_argvs("echo 'unfinished")
    assert candidates == [["bash","-c","echo 'unfinished"]]
    assert scan._reveal(b"\xff\xd8\xff\xfe\x00\x01bad","binary") == []
    payload=b"comment\x00\x00invalid compressed bytes"
    png=b"\x89PNG\r\n\x1a\n"+len(payload).to_bytes(4,"big")+b"zTXt"+payload+b"\x00"*4
    assert scan._reveal(png,"binary") == []
    impossible=b"\x89PNG\r\n\x1a\n"+(65535).to_bytes(4,"big")+b"tEXt"
    assert scan._png_chunks(impossible) == []
