from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid5

from aegisx_agent.events import NormalizedEvent, Observation, normalize_observation
from aegisx_agent.realtime.types import KernelEventKind, KernelLifecycleRecord

AEGISX_KERNEL_EVENT_NAMESPACE = UUID("90147341-5b0b-582c-88fb-433ab3d07ce1")
CLOCK_DISCONTINUITY_THRESHOLD_SECONDS = 2.0


@dataclass(frozen=True, slots=True)
class ClockAnchor:
    boottime_ns: int
    utc: datetime

    def __post_init__(self) -> None:
        if self.boottime_ns < 0:
            raise ValueError("boottime_ns must be non-negative")
        if self.utc.tzinfo is None or self.utc.utcoffset() is None:
            raise ValueError("utc must be timezone-aware")
        object.__setattr__(self, "utc", self.utc.astimezone(UTC))

    def project(self, boottime_ns: int) -> datetime:
        delta_ns = boottime_ns - self.boottime_ns
        return self.utc + timedelta(microseconds=delta_ns // 1_000)


@dataclass(frozen=True, slots=True)
class ClockAssessment:
    anchor: ClockAnchor
    category: Literal["CLOCK_DISCONTINUITY"] | None
    offset_seconds: float


def assess_clock(
    anchor: ClockAnchor,
    *,
    observed_boottime_ns: int,
    observed_utc: datetime,
) -> ClockAssessment:
    if observed_boottime_ns < 0:
        raise ValueError("observed_boottime_ns must be non-negative")
    if observed_utc.tzinfo is None or observed_utc.utcoffset() is None:
        raise ValueError("observed_utc must be timezone-aware")
    resolved_utc = observed_utc.astimezone(UTC)
    offset_seconds = (resolved_utc - anchor.project(observed_boottime_ns)).total_seconds()
    if abs(offset_seconds) <= CLOCK_DISCONTINUITY_THRESHOLD_SECONDS:
        return ClockAssessment(anchor=anchor, category=None, offset_seconds=offset_seconds)
    return ClockAssessment(
        anchor=ClockAnchor(boottime_ns=observed_boottime_ns, utc=resolved_utc),
        category="CLOCK_DISCONTINUITY",
        offset_seconds=offset_seconds,
    )


def kernel_event_uuid(external_device_id: str, record: KernelLifecycleRecord) -> UUID:
    if not external_device_id:
        raise ValueError("external_device_id must not be empty")
    identity = record.identity
    canonical_name = "|".join(
        (
            external_device_id,
            str(identity.boot_id),
            record.kind.value,
            str(identity.tgid),
            str(identity.process_start_boottime_ns),
            str(record.event_boottime_ns),
        )
    )
    return uuid5(AEGISX_KERNEL_EVENT_NAMESPACE, canonical_name)


def _identity_data(record: KernelLifecycleRecord) -> dict[str, str | int]:
    return {
        "boot_id": str(record.identity.boot_id),
        "process_start_time_ns": record.identity.process_start_boottime_ns,
        "kernel_event_time_ns": record.event_boottime_ns,
    }


def _observation(record: KernelLifecycleRecord, anchor: ClockAnchor) -> Observation:
    started_at = anchor.project(record.identity.process_start_boottime_ns).isoformat()
    identity_data = _identity_data(record)
    if record.kind is KernelEventKind.FORK:
        return Observation(
            event_type="process.started",
            source="process_ebpf",
            data={
                "pid": record.identity.tgid,
                "ppid": record.parent_tgid,
                "name": record.comm,
                "executable": record.executable,
                "user": None,
                "command_line": [],
                "started_at": started_at,
                **identity_data,
                "uid": record.uid,
            },
        )
    if record.kind is KernelEventKind.EXEC:
        return Observation(
            event_type="process.exec_observed",
            source="process_ebpf",
            data={
                "pid": record.identity.tgid,
                "ppid": record.parent_tgid,
                "name": record.comm,
                "executable": record.executable,
                "command_line": list(record.command_line),
                "executed_at": anchor.project(record.event_boottime_ns).isoformat(),
                **(
                    {
                        "exec_file_provenance": record.exec_file_provenance.model_dump(
                            mode="json", exclude_none=True
                        )
                    }
                    if record.exec_file_provenance is not None
                    else {}
                ),
                **identity_data,
                "uid": record.uid,
            },
        )
    return Observation(
        event_type="process.exited",
        source="process_ebpf",
        data={
            "pid": record.identity.tgid,
            "started_at": started_at,
            **identity_data,
            "exit_code": record.exit_code,
            "signal": record.signal,
        },
    )


def normalize_kernel_record(
    external_device_id: str,
    record: KernelLifecycleRecord,
    anchor: ClockAnchor,
) -> NormalizedEvent:
    return normalize_observation(
        _observation(record, anchor),
        event_id=str(kernel_event_uuid(external_device_id, record)),
        timestamp=anchor.project(record.event_boottime_ns),
    )
