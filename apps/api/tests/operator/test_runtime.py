import json
import os
from datetime import UTC, datetime, timedelta

import pytest

from aegisx_api.operator.runtime import runtime_summary


@pytest.mark.parametrize(
    "state,reason,mode,available,unknown",
    [("active", None, "enriched", 2, 1), ("unavailable", "unsupported", "legacy", 0, 0)],
)
def test_runtime_v3_separates_provenance_from_lifecycle_and_credentials(
    tmp_path, state, reason, mode, available, unknown
) -> None:
    path = tmp_path / "runtime.json"
    payload = {
        "schema_version": 3,
        "pid": os.getpid(),
        "updated_at": datetime.now(UTC).isoformat(),
        "state": "REALTIME_HEALTHY",
        "lost": 0,
        "delivery": "delivered",
        "provenance": {
            "requested": True,
            "state": state,
            "capture_mode": mode,
            "reason": reason,
            "attempted": available + unknown,
            "available": available,
            "unknown": unknown,
        },
    }
    path.write_text(json.dumps(payload))
    summary = runtime_summary(path)
    assert "Enhanced realtime healthy" in summary
    assert f"exec context {state}" in summary
    assert "credentials not requested" in summary
    if state == "active":
        assert "available=2 unknown=1" in summary


@pytest.mark.parametrize(
    "change",
    [
        {"attempted": 1},
        {"available": True},
        {"requested": False},
        {"state": "active", "capture_mode": "legacy"},
        {"reason": "secret"},
        {"inode": 1},
    ],
)
def test_runtime_v3_rejects_unproven_provenance_status_without_leaking(tmp_path, change) -> None:
    path = tmp_path / "runtime.json"
    status = {
        "requested": True,
        "state": "active",
        "capture_mode": "enriched",
        "reason": None,
        "attempted": 0,
        "available": 0,
        "unknown": 0,
        **change,
    }
    path.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "pid": os.getpid(),
                "updated_at": datetime.now(UTC).isoformat(),
                "state": "REALTIME_HEALTHY",
                "lost": 0,
                "delivery": "delivered",
                "provenance": status,
            }
        )
    )
    assert "unavailable or stale" in runtime_summary(path)
    assert "secret" not in runtime_summary(path)


@pytest.mark.parametrize(
    "state,reason,lost,errors,label",
    [
        ("active", None, 0, 0, "credentials active"),
        ("unavailable", "unsupported", 0, 0, "credentials unavailable: unsupported"),
        ("unavailable", "permission_denied", 0, 0, "credentials unavailable: permission_denied"),
        ("failed", "record_loss", 2, 0, "credentials failed: record_loss"),
        ("failed", "capture_failure", 0, 1, "credentials failed: capture_failure"),
    ],
)
def test_runtime_v2_reports_credentials_independently(
    tmp_path, state, reason, lost, errors, label
) -> None:
    path = tmp_path / "runtime.json"
    now = datetime.now(UTC)
    payload = {
        "schema_version": 2,
        "pid": os.getpid(),
        "updated_at": now.isoformat(),
        "state": "REALTIME_HEALTHY",
        "lost": 0,
        "delivery": "delivered",
        "credentials": {
            "state": state,
            "reason": reason,
            "produced": 0,
            "consumed": 0,
            "lost": lost,
            "capture_errors": errors,
            "last_credential_sequence": 0,
            "ring_size": 1024 * 1024,
        },
    }
    path.write_text(json.dumps(payload))
    summary = runtime_summary(path, now=now)
    assert "Enhanced realtime healthy" in summary
    assert label in summary
    assert "unavailable or stale" in runtime_summary(path, now=now + timedelta(seconds=16))


def test_runtime_v1_cannot_claim_credential_health(tmp_path) -> None:
    path = tmp_path / "runtime.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "pid": os.getpid(),
                "updated_at": datetime.now(UTC).isoformat(),
                "state": "REALTIME_HEALTHY",
                "lost": 0,
                "delivery": "delivered",
            }
        )
    )
    assert "credentials unknown" in runtime_summary(path)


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
