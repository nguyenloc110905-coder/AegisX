import runpy
from pathlib import Path

import pytest


@pytest.fixture
def demo():
    return runpy.run_path(str(Path(__file__).parents[3] / "scripts/validate-execution-safely.py"))


def test_demo_summary_distinguishes_benign_control_and_context_matches(demo, capsys):
    demo["print_results"]({"normal": True, "temporary": True, "fd": True}, [], Path("proof.json"))
    output = capsys.readouterr().out
    assert "[PASS] normal" in output
    assert "no execution-path detection" in output
    assert "EXEC_TEMP_PATH" in output and "EXEC_FD_PATH" in output
    assert "[PASS] pipeline" in output
    assert "not a malware" in output


def test_demo_cannot_claim_pipeline_pass_after_an_evidence_failure(demo, capsys):
    demo["print_results"](
        {"normal": True, "temporary": True, "fd": True},
        ["journal_checksum_or_ack"], Path("proof.json"),
    )
    output = capsys.readouterr().out
    assert "[FAIL] pipeline" in output
    assert "[PASS] pipeline" not in output


def test_missing_cases_do_not_count_as_pipeline_success(demo, capsys):
    demo["print_results"]({}, [], Path("proof.json"))
    assert "[FAIL] pipeline" in capsys.readouterr().out


def test_stale_realtime_stops_demo_before_any_fixture(demo, monkeypatch, capsys):
    monkeypatch.setitem(demo["cli"].__globals__, "runtime_summary", lambda path: "stale")
    assert demo["cli"]() == 2
    assert "Start aegisx run" in capsys.readouterr().out
