import json
import os
from datetime import UTC, datetime, timedelta

import pytest

from aegisx_api.operator.runtime import runtime_summary


def test_runtime_requires_fresh_live_process_and_rejects_invalid_state(tmp_path) -> None:
    path = tmp_path / "runtime.json"
    now = datetime.now(UTC)
    payload = {
        "schema_version": 1,
        "pid": os.getpid(),
        "updated_at": now.isoformat(),
        "state": "REALTIME_HEALTHY",
        "lost": 0,
        "delivery": "delivered",
    }
    path.write_text(json.dumps(payload))
    assert "Enhanced realtime healthy" in runtime_summary(path, now=now)
    assert "unavailable" in runtime_summary(path, now=now + timedelta(seconds=16))
    payload["state"] = "POLLING_FALLBACK"
    path.write_text(json.dumps(payload))
    assert "Polling fallback" in runtime_summary(path, now=now)
    payload["state"] = "secret-malformed"
    path.write_text(json.dumps(payload))
    assert "secret-malformed" not in runtime_summary(path, now=now)
    assert "unavailable" in runtime_summary(path, now=now)


def test_missing_malformed_and_stopped_runtime_never_claim_realtime(tmp_path) -> None:
    path = tmp_path / "runtime.json"
    assert "unavailable" in runtime_summary(path)
    path.write_text("not-json")
    assert "unavailable" in runtime_summary(path)
    path.write_text(json.dumps({"schema_version": 1, "state": "STOPPED"}))
    assert "unavailable" in runtime_summary(path)


@pytest.mark.parametrize(
    "change",
    [
        {"pid": True},
        {"pid": -1},
        {"lost": -1},
        {"lost": True},
        {"updated_at": "2026-10-06T00:00:00"},
        {"delivery": "secret-invalid"},
        {"schema_version": 2},
        {"schema_version": True},
    ],
)
def test_runtime_rejects_invalid_contract_without_leaking_values(tmp_path, change) -> None:
    path = tmp_path / "runtime.json"
    payload = {
        "schema_version": 1,
        "pid": os.getpid(),
        "updated_at": datetime.now(UTC).isoformat(),
        "state": "REALTIME_HEALTHY",
        "lost": 0,
        "delivery": "delivered",
    }
    payload.update(change)
    path.write_text(json.dumps(payload))
    summary = runtime_summary(path)
    assert "unavailable" in summary
    assert "secret" not in summary


def test_runtime_reader_refuses_symlinks_large_files_and_fifo_without_blocking(tmp_path) -> None:
    target = tmp_path / "target.json"
    target.write_text("x" * 4097)
    assert "unavailable" in runtime_summary(target)
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert "unavailable" in runtime_summary(link)
    fifo = tmp_path / "status-fifo"
    os.mkfifo(fifo)
    assert "unavailable" in runtime_summary(fifo)
