"""Task credential facts; never process-membership state or malware attribution."""

import json
from typing import Annotated, Literal, Self
from uuid import UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aegisx_agent.events import NormalizedEvent, Observation, normalize_observation
from aegisx_agent.realtime.normalization import AEGISX_KERNEL_EVENT_NAMESPACE, ClockAnchor

type U32 = Annotated[int, Field(ge=0, le=2**32 - 1)]
type PositivePid = Annotated[int, Field(gt=0, le=2**31 - 1)]
type KernelTime = Annotated[int, Field(ge=0, le=2**63 - 1)]
type CredentialReason = Literal[
    "unsupported", "permission_denied", "start_failure", "capture_failure", "record_loss"
]
type Counter = Annotated[int, Field(ge=0, le=2**64 - 1)]


class CredentialStartupStatus(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    requested: bool
    state: Literal["active", "unavailable"]
    reason: CredentialReason | None

    @model_validator(mode="after")
    def valid_startup(self) -> Self:
        if (
            not self.requested
            or (self.state == "active" and self.reason is not None)
            or (
                self.state == "unavailable"
                and self.reason not in {"unsupported", "permission_denied", "start_failure"}
            )
        ):
            raise ValueError("credential startup state/reason is inconsistent")
        return self


class CredentialCoverageStatus(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    state: Literal["active", "unavailable", "failed"]
    reason: CredentialReason | None
    produced: Counter
    consumed: Counter
    lost: Counter
    capture_errors: Counter
    last_credential_sequence: Counter
    ring_size: Annotated[int, Field(ge=1024 * 1024, le=1024 * 1024)]

    @model_validator(mode="after")
    def valid_coverage(self) -> Self:
        if self.consumed > self.produced:
            raise ValueError("credential consumed count exceeds produced")
        if self.state == "active" and (self.reason is not None or self.capture_errors or self.lost):
            raise ValueError("active credential coverage cannot hide loss")
        if self.state == "unavailable" and (
            self.reason not in {"unsupported", "permission_denied", "start_failure"}
            or any(
                (
                    self.produced,
                    self.consumed,
                    self.lost,
                    self.capture_errors,
                    self.last_credential_sequence,
                )
            )
        ):
            raise ValueError("unavailable credential startup cannot claim captured records")
        if self.state == "failed" and self.reason not in {"capture_failure", "record_loss"}:
            raise ValueError("failed credential coverage requires a bounded failure reason")
        return self


class CredentialSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    ruid: U32
    euid: U32
    suid: U32
    fsuid: U32
    rgid: U32
    egid: U32
    sgid: U32
    fsgid: U32
    user_namespace_inum: Annotated[int, Field(gt=0, le=2**32 - 1)]
    user_namespace_level: Annotated[int, Field(ge=0, le=2**31 - 1)]


class CredentialChangeRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    boot_id: UUID
    tgid: PositivePid
    tid: PositivePid
    process_start_time_ns: KernelTime
    task_start_time_ns: KernelTime
    kernel_entry_time_ns: KernelTime
    kernel_event_time_ns: KernelTime
    before: CredentialSnapshot
    after: CredentialSnapshot
    observed_fields_version: Annotated[int, Field(ge=1, le=1)]
    subject_scope: Literal["task"]
    capture_method: Literal["commit_creds_fexit"]

    @model_validator(mode="after")
    def validate_transition(self) -> Self:
        if (
            not max(self.process_start_time_ns, self.task_start_time_ns)
            <= self.kernel_entry_time_ns
            <= self.kernel_event_time_ns
        ):
            raise ValueError("credential identity/time ordering is invalid")
        if self.before == self.after:
            raise ValueError("unchanged tracked fields are not a credential transition")
        return self


def normalize_credential_record(
    external_device_id: str,
    record: CredentialChangeRecord,
    anchor: ClockAnchor,
) -> NormalizedEvent:
    if not external_device_id:
        raise ValueError("external_device_id must not be empty")
    # Snapshot field order is the fixed v1 ABI order declared above. Session,
    # transport sequence and wall-clock anchor must not change a replay's UUID.
    name = json.dumps(
        [
            external_device_id,
            "process.credentials_changed",
            str(record.boot_id),
            record.tgid,
            record.process_start_time_ns,
            record.tid,
            record.task_start_time_ns,
            record.kernel_entry_time_ns,
            record.kernel_event_time_ns,
            list(record.before.model_dump().values()),
            list(record.after.model_dump().values()),
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    data = record.model_dump(mode="json", exclude={"tgid"})
    data["pid"] = record.tgid
    return normalize_observation(
        Observation(
            event_type="process.credentials_changed", source="process_ebpf_credentials", data=data
        ),
        event_id=str(uuid5(AEGISX_KERNEL_EVENT_NAMESPACE, name)),
        timestamp=anchor.project(record.kernel_event_time_ns),
    )
