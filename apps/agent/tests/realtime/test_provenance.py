"""Kernel-context evidence must not masquerade as userspace file identity."""

from dataclasses import replace
from datetime import UTC, datetime
from uuid import UUID

import pytest
from pydantic import ValidationError

from aegisx_agent.realtime.normalization import ClockAnchor, normalize_kernel_record
from aegisx_agent.realtime.provenance import ExecFileProvenance
from aegisx_agent.realtime.types import KernelEventKind, KernelLifecycleRecord, ProcessIdentity


def available() -> dict[str, object]:
    return {
        "version": 2,
        "state": "available",
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
        "identity_scope": "kernel_inode_superblock",
        "reason": "none",
        "dev_major": 0,
        "dev_minor": 32,
        "file_type": 32768,
        "inode": 18446744073709551615,
        "link_count": 1,
        "filesystem_magic": 2435016766,
    }


def record() -> KernelLifecycleRecord:
    return KernelLifecycleRecord(
        kind=KernelEventKind.EXEC,
        identity=ProcessIdentity(UUID("11111111-2222-3333-4444-555555555555"), 42, 100),
        event_boottime_ns=200,
        pid=42,
        parent_tgid=1,
        uid=1000,
        comm="python",
        executable="/usr/bin/python3",
    )


def test_available_metadata_survives_normalization_without_changing_uuid() -> None:
    anchor = ClockAnchor(0, datetime(2026, 10, 30, tzinfo=UTC))
    legacy = normalize_kernel_record("device", record(), anchor)
    enriched = normalize_kernel_record(
        "device", replace(record(), exec_file_provenance=ExecFileProvenance(**available())), anchor
    )
    assert enriched.id == legacy.id
    assert "exec_file_provenance" not in legacy.data
    assert enriched.data["exec_file_provenance"] == available()


@pytest.mark.parametrize(
    "state,reason",
    [
        ("unknown", "read_failure"),
        ("unknown", "missing_file"),
        ("unavailable", "feature_unavailable"),
    ],
)
def test_absent_file_evidence_keeps_valid_exec_without_inventing_scalars(state, reason) -> None:
    payload = {
        k: v
        for k, v in available().items()
        if k in {"version", "state", "capture_method", "scope", "identity_scope", "reason"}
    }
    payload.update(state=state, reason=reason)
    provenance = ExecFileProvenance(**payload)
    assert provenance.model_dump(mode="json", exclude_none=True) == payload
    event = normalize_kernel_record(
        "device",
        replace(record(), exec_file_provenance=provenance),
        ClockAnchor(0, datetime(2026, 10, 30, tzinfo=UTC)),
    )
    assert event.event_type == "process.exec_observed"
    assert event.data["exec_file_provenance"] == payload
    for scalar in (
        "inode",
        "filesystem_magic",
        "link_count",
        "file_type",
        "dev_major",
        "dev_minor",
    ):
        with pytest.raises(ValidationError):
            ExecFileProvenance(**{**payload, scalar: None})


@pytest.mark.parametrize(
    "change",
    [
        {"version": 1},
        {"version": True},
        {"version": 2.0},
        {"identity_scope": "userspace_stat"},
        {"filesystem_magic": True},
        {"inode": "42"},
        {"inode": 1.0},
        {"inode": 2**64},
        {"dev_major": 4096},
        {"dev_minor": 2**20},
        {"link_count": 2**32},
        {"file_type": 0o100755},
        {"reason": "read_failure"},
        {"unknown_field": 0},
        {"filesystem_magic": None},
    ],
)
def test_invalid_evidence_is_rejected(change: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ExecFileProvenance(**{**available(), **change})


@pytest.mark.parametrize("kind", [KernelEventKind.FORK, KernelEventKind.EXIT])
def test_metadata_cannot_be_attached_to_non_exec(kind: KernelEventKind) -> None:
    with pytest.raises(ValueError, match="exec"):
        replace(record(), kind=kind, exec_file_provenance=ExecFileProvenance(**available()))
