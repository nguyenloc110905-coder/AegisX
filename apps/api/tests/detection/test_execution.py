# ruff: noqa: S108 -- synthetic path strings, no files created
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from aegisx_api.detection.defaults import create_default_engine
from aegisx_api.models.event import Event


def execution(path: str = "/usr/bin/true", uid: int = 1000) -> Event:
    return Event(
        id=uuid4(),
        device_id=uuid4(),
        schema_version=1,
        timestamp=datetime.now(UTC),
        event_type="process.exec_observed",
        source="process_ebpf",
        severity_hint="normal",
        metadata_={},
        data={
            "pid": 42,
            "ppid": 1,
            "name": "true",
            "executable": path,
            "uid": uid,
            "executed_at": datetime.now(UTC).isoformat(),
            "boot_id": str(uuid4()),
            "process_start_time_ns": 1000,
            "kernel_event_time_ns": 2000,
        },
    )


@pytest.mark.parametrize(
    ("path", "uid", "rule_id", "severity", "score"),
    [
        ("/tmp/demo", 1000, "EXEC_TEMP_PATH", "low", 10),
        ("/var/tmp/build/program", 1000, "EXEC_TEMP_PATH", "low", 10),
        ("/dev/shm/program", 1000, "EXEC_TEMP_PATH", "low", 10),
        ("/tmp/installer", 0, "EXEC_TEMP_PATH_UID0", "medium", 20),
        ("/dev/fd/3", 1000, "EXEC_FD_PATH", "low", 10),
        ("/proc/self/fd/0", 1000, "EXEC_FD_PATH", "low", 10),
        ("/proc/42/fd/8", 0, "EXEC_FD_PATH", "low", 10),
        ("/proc/thread-self/fd/9", 1000, "EXEC_FD_PATH", "low", 10),
        ("/dev/fd/3/bin/true", 1000, "EXEC_FD_PATH", "low", 10),
    ],
)
def test_default_execution_pack_returns_one_explainable_evidence_linked_match(
    path: str,
    uid: int,
    rule_id: str,
    severity: str,
    score: int,
) -> None:
    source = execution(path, uid)
    results = create_default_engine().evaluate(source)
    assert len(results) == 1
    result = results[0]
    assert (result.rule_id, result.severity, result.score_contribution) == (
        rule_id,
        severity,
        score,
    )
    assert result.device_id == source.device_id
    assert result.source_event_id == source.id
    assert result.evidence_event_ids == (source.id,)
    assert result.timestamp == source.timestamp
    assert path in result.reason
    assert "PID 42" in result.reason
    assert f"UID {uid}" in result.reason
    assert "not proof of malware" in result.reason


@pytest.mark.parametrize(
    "path",
    [
        "/usr/bin/python3",
        "/usr/bin/bash",
        "/home/student/build/demo",
        "/tmpx/demo",
        "/var/tmpx/demo",
        "/dev/shmx/demo",
        "/tmp",
        "/tmp/",
        "./demo",
        "tmp/demo",
        "/tmp/../usr/bin/true",
        "/tmp/./demo",
        "//tmp/demo",
        "/tmp//demo",
        "/proc/42/fd/not-a-number",
        "/proc/0/fd/3",
        "/dev/fd/-1",
        "/dev/fd/3/../demo",
        "/proc/self/fdx/3",
        "/tmp/demo\nforged",
        "/tmp/demo\x1b[31m",
    ],
)
def test_execution_pack_rejects_irrelevant_ambiguous_and_control_paths(path: str) -> None:
    assert create_default_engine().evaluate(execution(path)) == []


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("pid", True),
        ("pid", 0),
        ("pid", "42"),
        ("uid", None),
        ("uid", True),
        ("uid", -1),
        ("uid", 2**32),
        ("uid", "0"),
        ("executable", None),
        ("boot_id", "invalid"),
        ("boot_id", None),
        ("process_start_time_ns", None),
        ("process_start_time_ns", True),
        ("kernel_event_time_ns", 999),
    ],
)
def test_execution_pack_fails_closed_for_malformed_used_evidence(field: str, value) -> None:
    source = execution("/tmp/demo")
    source.data[field] = value
    assert create_default_engine().evaluate(source) == []


@pytest.mark.parametrize("event_type", ["process.started", "process.exited", "system.status"])
def test_snapshot_and_other_events_cannot_match_execution_rules(event_type: str) -> None:
    source = execution("/tmp/demo")
    source.event_type = event_type
    assert create_default_engine().evaluate(source) == []


def test_compiled_development_program_is_context_only_not_high_risk_malware() -> None:
    (result,) = create_default_engine().evaluate(execution("/tmp/build-my-project/demo"))
    assert result.severity == "low"
    assert result.score_contribution == 10
    assert "not proof of malware" in result.reason


def test_unknown_source_cannot_claim_enhanced_exec_evidence() -> None:
    source = execution("/tmp/demo")
    source.source = "process_collector"
    assert create_default_engine().evaluate(source) == []


def test_long_reported_path_keeps_full_evidence_but_bounds_persisted_reason() -> None:
    path = "/tmp/" + "'" * 4091
    source = execution(path)
    (result,) = create_default_engine().evaluate(source)
    assert len(result.reason) <= 2048
    assert "truncated" in result.reason
    assert "not proof of malware" in result.reason
    assert source.data["executable"] == path
    assert result.evidence_event_ids == (source.id,)


@pytest.mark.parametrize("pid", [2**31, 10**2100], ids=["out-of-range", "huge"])
def test_non_kernel_pid_cannot_overflow_the_detection_reason(pid: int) -> None:
    source = execution("/tmp/demo")
    source.data["pid"] = pid
    assert create_default_engine().evaluate(source) == []
