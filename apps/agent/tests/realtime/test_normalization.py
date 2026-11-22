from datetime import UTC, datetime
from uuid import UUID

import pytest

from aegisx_agent.events import Observation, normalize_observation
from aegisx_agent.realtime.normalization import (
    AEGISX_KERNEL_EVENT_NAMESPACE,
    ClockAnchor,
    assess_clock,
    kernel_event_uuid,
    normalize_kernel_record,
)
from aegisx_agent.realtime.types import (
    KernelEventKind,
    KernelLifecycleRecord,
    ProcessIdentity,
)

BOOT_ID = UUID("11111111-2222-3333-4444-555555555555")
OTHER_BOOT_ID = UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
ANCHOR = ClockAnchor(
    boottime_ns=900_000_000_000,
    utc=datetime(2026, 9, 28, tzinfo=UTC),
)
IDENTITY = ProcessIdentity(
    boot_id=BOOT_ID,
    tgid=4242,
    process_start_boottime_ns=987_654_321_000,
)


def record(
    kind: KernelEventKind,
    *,
    identity: ProcessIdentity = IDENTITY,
    event_boottime_ns: int = 987_654_322_000,
    pid: int = 4242,
    executable: str | None = None,
    exit_code: int | None = None,
    signal: int | None = None,
    command_line: tuple[str, ...] = (),
) -> KernelLifecycleRecord:
    return KernelLifecycleRecord(
        kind=kind,
        identity=identity,
        event_boottime_ns=event_boottime_ns,
        pid=pid,
        parent_tgid=17,
        uid=1000,
        comm="worker",
        executable=executable,
        exit_code=exit_code,
        signal=signal,
        command_line=command_line,
    )


def test_kernel_uuid_has_exact_stable_vector() -> None:
    item = record(KernelEventKind.FORK)

    assert AEGISX_KERNEL_EVENT_NAMESPACE == UUID("90147341-5b0b-582c-88fb-433ab3d07ce1")
    assert kernel_event_uuid("device-123", item) == UUID("fdbbf3b6-2cd5-532e-a113-14461a715671")
    assert kernel_event_uuid("device-123", item) == kernel_event_uuid("device-123", item)


def test_fork_normalizes_to_truthful_process_started_event() -> None:
    event = normalize_kernel_record("device-123", record(KernelEventKind.FORK), ANCHOR)

    assert event.id == "fdbbf3b6-2cd5-532e-a113-14461a715671"
    assert event.event_type == "process.started"
    assert event.source == "process_ebpf"
    assert event.timestamp == datetime(2026, 9, 28, 0, 1, 27, 654322, tzinfo=UTC)
    assert event.data == {
        "pid": 4242,
        "ppid": 17,
        "name": "worker",
        "executable": None,
        "user": None,
        "command_line": [],
        "started_at": "2026-09-28T00:01:27.654321+00:00",
        "boot_id": str(BOOT_ID),
        "process_start_time_ns": 987_654_321_000,
        "kernel_event_time_ns": 987_654_322_000,
        "uid": 1000,
    }


def test_exec_is_observation_not_another_process_start() -> None:
    first = normalize_kernel_record(
        "device-123",
        record(
            KernelEventKind.EXEC,
            executable="/usr/bin/python3",
            event_boottime_ns=987_654_323_000,
        ),
        ANCHOR,
    )
    second = normalize_kernel_record(
        "device-123",
        record(
            KernelEventKind.EXEC,
            executable="/usr/bin/bash",
            event_boottime_ns=987_654_323_999,
        ),
        ANCHOR,
    )

    assert first.id == "9f6373a2-8237-5322-8011-c302bfabffb7"
    assert first.event_type == "process.exec_observed"
    assert first.data["executable"] == "/usr/bin/python3"
    assert first.data["executed_at"] == "2026-09-28T00:01:27.654323+00:00"
    assert second.event_type == "process.exec_observed"
    assert second.id != first.id
    assert second.data["process_start_time_ns"] == first.data["process_start_time_ns"]


def test_exec_carries_in_kernel_command_line() -> None:
    event = normalize_kernel_record(
        "device-123",
        record(
            KernelEventKind.EXEC,
            executable="/usr/bin/bash",
            event_boottime_ns=987_654_323_000,
            command_line=("bash", "-c", ": payload"),
        ),
        ANCHOR,
    )

    assert event.event_type == "process.exec_observed"
    assert event.data["command_line"] == ["bash", "-c", ": payload"]


def test_exec_without_kernel_argv_yields_empty_command_line() -> None:
    event = normalize_kernel_record(
        "device-123",
        record(KernelEventKind.EXEC, executable="/usr/bin/python3"),
        ANCHOR,
    )

    assert event.data["command_line"] == []


def test_exit_keeps_canonical_identity_and_exit_evidence() -> None:
    event = normalize_kernel_record(
        "device-123",
        record(
            KernelEventKind.EXIT,
            event_boottime_ns=987_654_324_000,
            exit_code=7,
            signal=9,
        ),
        ANCHOR,
    )

    assert event.id == "c0471f70-0369-599d-87e5-0d48f65a4e0c"
    assert event.event_type == "process.exited"
    assert event.data == {
        "pid": 4242,
        "started_at": "2026-09-28T00:01:27.654321+00:00",
        "boot_id": str(BOOT_ID),
        "process_start_time_ns": 987_654_321_000,
        "kernel_event_time_ns": 987_654_324_000,
        "exit_code": 7,
        "signal": 9,
    }


def test_pid_reuse_and_reboot_create_distinct_identity_and_uuid() -> None:
    reused = record(
        KernelEventKind.FORK,
        identity=ProcessIdentity(
            boot_id=BOOT_ID,
            tgid=4242,
            process_start_boottime_ns=987_700_000_000,
        ),
        event_boottime_ns=987_700_001_000,
    )
    rebooted = record(
        KernelEventKind.FORK,
        identity=ProcessIdentity(
            boot_id=OTHER_BOOT_ID,
            tgid=4242,
            process_start_boottime_ns=1_000_000,
        ),
        event_boottime_ns=1_001_000,
    )

    assert reused.identity != IDENTITY
    assert rebooted.identity != IDENTITY
    assert kernel_event_uuid("device-123", reused) != kernel_event_uuid(
        "device-123", record(KernelEventKind.FORK)
    )
    assert kernel_event_uuid("device-123", rebooted) != kernel_event_uuid(
        "device-123", record(KernelEventKind.FORK)
    )


@pytest.mark.parametrize(
    ("identity", "pid"),
    [
        (ProcessIdentity(boot_id=BOOT_ID, tgid=4242, process_start_boottime_ns=1), 4243),
        (ProcessIdentity(boot_id=BOOT_ID, tgid=4242, process_start_boottime_ns=1), 0),
    ],
)
def test_thread_or_non_positive_pid_record_is_rejected(identity: ProcessIdentity, pid: int) -> None:
    with pytest.raises(ValueError, match="process leader"):
        record(KernelEventKind.FORK, identity=identity, pid=pid)


@pytest.mark.parametrize(
    "factory",
    [
        lambda: ProcessIdentity(boot_id=BOOT_ID, tgid=0, process_start_boottime_ns=1),
        lambda: ProcessIdentity(boot_id=BOOT_ID, tgid=1, process_start_boottime_ns=-1),
        lambda: KernelLifecycleRecord(
            kind=KernelEventKind.FORK,
            identity=IDENTITY,
            event_boottime_ns=-1,
            pid=4242,
            parent_tgid=0,
            uid=0,
            comm="worker",
        ),
    ],
)
def test_non_positive_or_negative_kernel_identity_values_are_rejected(factory) -> None:
    with pytest.raises(ValueError):
        factory()


def test_clock_discontinuity_refreshes_anchor_without_changing_process_identity() -> None:
    result = assess_clock(
        ANCHOR,
        observed_boottime_ns=910_000_000_000,
        observed_utc=datetime(2026, 9, 28, 0, 0, 13, tzinfo=UTC),
    )

    assert result.category == "CLOCK_DISCONTINUITY"
    assert result.offset_seconds == pytest.approx(3.0)
    assert result.anchor == ClockAnchor(
        boottime_ns=910_000_000_000,
        utc=datetime(2026, 9, 28, 0, 0, 13, tzinfo=UTC),
    )
    assert IDENTITY == ProcessIdentity(
        boot_id=BOOT_ID,
        tgid=4242,
        process_start_boottime_ns=987_654_321_000,
    )


def test_clock_requires_aware_utc_and_accepts_two_second_boundary() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        ClockAnchor(boottime_ns=1, utc=datetime(2026, 9, 28))

    result = assess_clock(
        ANCHOR,
        observed_boottime_ns=910_000_000_000,
        observed_utc=datetime(2026, 9, 28, 0, 0, 12, tzinfo=UTC),
    )

    assert result.category is None
    assert result.anchor is ANCHOR


def test_polling_normalization_keeps_random_default_and_accepts_explicit_identity() -> None:
    observation = Observation(event_type="test", source="test", data={})

    first = normalize_observation(observation)
    second = normalize_observation(observation)
    explicit = normalize_observation(
        observation,
        event_id="00000000-0000-0000-0000-000000000001",
        timestamp=datetime(2026, 9, 28, tzinfo=UTC),
    )

    assert first.id != second.id
    assert explicit.id == "00000000-0000-0000-0000-000000000001"
    assert explicit.timestamp == datetime(2026, 9, 28, tzinfo=UTC)
