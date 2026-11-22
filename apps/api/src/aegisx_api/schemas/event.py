from datetime import datetime
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
    model_validator,
)

from aegisx_api.schemas.provenance import ExecFileProvenanceData

MAX_SIGNED_BIGINT = 2**63 - 1


def _require_aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")
    return value


class KernelIdentityData(BaseModel):
    boot_id: UUID | None = None
    process_start_time_ns: int | None = Field(default=None, ge=0, le=MAX_SIGNED_BIGINT)
    kernel_event_time_ns: int | None = Field(default=None, ge=0, le=MAX_SIGNED_BIGINT)

    @model_validator(mode="after")
    def validate_complete_identity(self) -> Self:
        fields = (self.boot_id, self.process_start_time_ns, self.kernel_event_time_ns)
        if any(value is not None for value in fields) and not all(
            value is not None for value in fields
        ):
            raise ValueError("kernel process identity must be entirely present or absent")
        if (
            self.process_start_time_ns is not None
            and self.kernel_event_time_ns is not None
            and self.kernel_event_time_ns < self.process_start_time_ns
        ):
            raise ValueError("kernel event time must not precede process start")
        return self

    @property
    def has_kernel_identity(self) -> bool:
        return self.boot_id is not None


class ProcessStartedData(KernelIdentityData):
    pid: int = Field(gt=0)
    ppid: int = Field(ge=0)
    name: str = Field(min_length=1, max_length=256)
    executable: str | None = Field(default=None, max_length=4096)
    user: str | None = Field(default=None, max_length=256)
    command_line: list[str] = Field(default_factory=list, max_length=256)
    started_at: datetime
    uid: int | None = Field(default=None, ge=0, le=2**32 - 1)

    _aware_started_at = field_validator("started_at")(_require_aware)


class ProcessExitedData(KernelIdentityData):
    pid: int = Field(gt=0)
    started_at: datetime
    exit_code: int | None = Field(default=None, ge=-(2**31), le=2**31 - 1)
    signal: int | None = Field(default=None, ge=0, le=255)

    _aware_started_at = field_validator("started_at")(_require_aware)


class ProcessCommandLineObservedData(ProcessStartedData):
    pid: int = Field(gt=0, strict=True)
    ppid: int = Field(ge=0, strict=True)
    name: str = Field(min_length=1, max_length=256, strict=True)
    executable: str | None = Field(default=None, max_length=4096, strict=True)
    user: str | None = Field(default=None, max_length=256, strict=True)
    command_line: list[Annotated[str, Field(strict=True)]] = Field(
        default_factory=list, max_length=64, strict=True
    )
    command_line_complete: bool = Field(strict=True)

    @field_validator("started_at", mode="before")
    @classmethod
    def require_snapshot_start_timestamp(cls, value: object) -> object:
        if not isinstance(value, (str, datetime)):
            raise ValueError("snapshot start time requires a textual or typed timestamp")
        return value

    @field_validator("command_line")
    @classmethod
    def require_bounded_command_line(cls, value: list[str]) -> list[str]:
        if sum(len(argument) for argument in value) > 4096:
            raise ValueError("snapshot command line exceeds 4096 characters")
        return value


class ProcessExecObservedData(KernelIdentityData):
    pid: int = Field(gt=0)
    ppid: int = Field(ge=0)
    name: str = Field(min_length=1, max_length=256)
    executable: str = Field(min_length=1, max_length=4096)
    # argv captured in-kernel at sched_process_exec (mm->arg_start..arg_end), so it
    # rides with the exec event free of the post-exec /proc race. Empty when the
    # kernel could not read the arg pages. Default keeps older events valid.
    command_line: list[str] = Field(default_factory=list, max_length=64)
    executed_at: datetime
    uid: int = Field(ge=0, le=2**32 - 1)
    exec_file_provenance: ExecFileProvenanceData | None = None

    @field_validator("command_line")
    @classmethod
    def require_bounded_exec_command_line(cls, value: list[str]) -> list[str]:
        if sum(len(argument) for argument in value) > 4096:
            raise ValueError("exec command line exceeds 4096 characters")
        return value

    @model_validator(mode="before")
    @classmethod
    def require_uncoerced_v2_exec_fields(cls, value: object) -> object:
        if not isinstance(value, dict):
            return value
        context = value.get("exec_file_provenance")
        if not isinstance(context, dict) or context.get("version") != 2:
            return value
        # Validate before inherited Pydantic coercion erases raw evidence types.
        # Keep the historical no-provenance/v1 input contract unchanged.
        for field in ("pid", "ppid", "uid", "process_start_time_ns", "kernel_event_time_ns"):
            if type(value.get(field)) is not int:
                raise ValueError(f"v2 exec evidence requires an integer {field}, without coercion")
        if not isinstance(value.get("executed_at"), (str, datetime)):
            raise ValueError("v2 exec evidence requires a textual or typed execution timestamp")
        return value

    _aware_executed_at = field_validator("executed_at")(_require_aware)

    @model_serializer(mode="wrap")
    def serialize_optional_provenance(
        self, handler: SerializerFunctionWrapHandler
    ) -> dict[str, object]:
        data: dict[str, object] = handler(self)
        if self.exec_file_provenance is None:
            data.pop("exec_file_provenance", None)
        return data


class ProcessResourceUsageData(BaseModel):
    pid: int = Field(gt=0)
    cpu_percent: float = Field(ge=0)
    memory_bytes: int = Field(ge=0)


class CredentialSnapshotData(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    ruid: int = Field(ge=0, le=2**32 - 1)
    euid: int = Field(ge=0, le=2**32 - 1)
    suid: int = Field(ge=0, le=2**32 - 1)
    fsuid: int = Field(ge=0, le=2**32 - 1)
    rgid: int = Field(ge=0, le=2**32 - 1)
    egid: int = Field(ge=0, le=2**32 - 1)
    sgid: int = Field(ge=0, le=2**32 - 1)
    fsgid: int = Field(ge=0, le=2**32 - 1)
    user_namespace_inum: int = Field(gt=0, le=2**32 - 1)
    user_namespace_level: int = Field(ge=0, le=2**31 - 1)


class ProcessCredentialsChangedData(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    boot_id: UUID = Field(strict=False)
    pid: int = Field(gt=0, le=2**31 - 1)
    tid: int = Field(gt=0, le=2**31 - 1)
    process_start_time_ns: int = Field(ge=0, le=MAX_SIGNED_BIGINT)
    task_start_time_ns: int = Field(ge=0, le=MAX_SIGNED_BIGINT)
    kernel_entry_time_ns: int = Field(ge=0, le=MAX_SIGNED_BIGINT)
    kernel_event_time_ns: int = Field(ge=0, le=MAX_SIGNED_BIGINT)
    before: CredentialSnapshotData
    after: CredentialSnapshotData
    observed_fields_version: int = Field(ge=1, le=1)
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


class SystemStatusData(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    os: str = Field(min_length=1, max_length=64)
    kernel: str = Field(min_length=1, max_length=128)
    uptime_seconds: float = Field(ge=0)
    cpu_count: int = Field(gt=0)
    memory_total_bytes: int = Field(gt=0)


class NetworkListenerData(BaseModel):
    pid: int | None = Field(default=None, gt=0)
    local_ip: IPvAnyAddress
    local_port: int = Field(ge=0, le=65535)
    protocol: Literal["tcp", "udp"]
    state: str = Field(min_length=1, max_length=32)


class NetworkConnectionData(NetworkListenerData):
    remote_ip: IPvAnyAddress
    remote_port: int = Field(ge=0, le=65535)


class EventEnvelope(BaseModel):
    id: UUID
    schema_version: Literal[1]
    timestamp: datetime
    source: str = Field(min_length=1, max_length=64)
    severity_hint: Literal["normal", "low", "medium", "high"] = "normal"
    metadata: dict[str, str | int | float | bool | None] = Field(default_factory=dict)

    _aware_timestamp = field_validator("timestamp")(_require_aware)

    @model_validator(mode="before")
    @classmethod
    def reject_misplaced_provenance(cls, value: object) -> object:
        if isinstance(value, dict):
            data = value.get("data")
            if (
                isinstance(data, dict)
                and "exec_file_provenance" in data
                and value.get("event_type") != "process.exec_observed"
            ):
                raise ValueError("exec file provenance is reserved for process.exec_observed")
        return value


class ProcessStartedEvent(EventEnvelope):
    event_type: Literal["process.started"]
    data: ProcessStartedData

    @model_validator(mode="after")
    def require_realtime_identity(self) -> Self:
        if self.source == "process_ebpf" and not self.data.has_kernel_identity:
            raise ValueError("process_ebpf lifecycle requires canonical kernel identity")
        return self


class ProcessExecObservedEvent(EventEnvelope):
    event_type: Literal["process.exec_observed"]
    data: ProcessExecObservedData

    @model_validator(mode="after")
    def require_kernel_identity(self) -> Self:
        if not self.data.has_kernel_identity:
            raise ValueError("process exec evidence requires canonical kernel identity")
        if self.data.exec_file_provenance is not None and self.source != "process_ebpf":
            raise ValueError("exec file provenance requires source process_ebpf")
        return self


class ProcessCommandLineObservedEvent(EventEnvelope):
    event_type: Literal["process.command_line_observed"]
    source: Literal["process_snapshot"]
    data: ProcessCommandLineObservedData

    @model_validator(mode="after")
    def reject_kernel_identity(self) -> Self:
        if self.data.has_kernel_identity:
            raise ValueError("snapshot command evidence cannot claim kernel identity")
        return self


class ProcessExitedEvent(EventEnvelope):
    event_type: Literal["process.exited"]
    data: ProcessExitedData

    @model_validator(mode="after")
    def require_realtime_identity(self) -> Self:
        if self.source == "process_ebpf" and not self.data.has_kernel_identity:
            raise ValueError("process_ebpf lifecycle requires canonical kernel identity")
        return self


class ProcessCredentialsChangedEvent(EventEnvelope):
    event_type: Literal["process.credentials_changed"]
    source: Literal["process_ebpf_credentials"]
    data: ProcessCredentialsChangedData


CoverageGapCategory = Literal[
    "STORAGE_LIMIT",
    "STORAGE_WRITE_FAILURE",
    "CLOCK_REGRESSION",
    "LEGACY_MIGRATION_FAILURE",
    "RING_BUFFER_LOSS",
    "HELPER_DISCONNECTED",
    "HELPER_PROTOCOL_ERROR",
    "REALTIME_UNSUPPORTED",
    "REALTIME_PERMISSION_DENIED",
    "REALTIME_START_FAILURE",
    "CLOCK_DISCONTINUITY",
    "REALTIME_RECONCILIATION_MISMATCH",
    "CREDENTIAL_UNSUPPORTED",
    "CREDENTIAL_PERMISSION_DENIED",
    "CREDENTIAL_START_FAILURE",
    "CREDENTIAL_CAPTURE_FAILURE",
    "CREDENTIAL_RECORD_LOSS",
]


class TelemetryCoverageGapData(BaseModel):
    gap_id: UUID
    component: Literal["realtime_process", "realtime_credentials", "local_store", "clock"]
    category: CoverageGapCategory
    started_at: datetime
    ended_at: datetime
    helper_session_id: UUID | None = None
    boot_id: UUID | None = None
    dropped_event_count: int | None = Field(default=None, ge=0, le=MAX_SIGNED_BIGINT)
    recovery_mode: Literal["realtime", "polling", "unavailable"]
    reason: str = Field(min_length=1, max_length=256, pattern=r"^[a-z0-9_ -]+$")

    @field_validator("started_at", "ended_at")
    @classmethod
    def require_aware_times(cls, value: datetime) -> datetime:
        return _require_aware(value)

    @model_validator(mode="after")
    def validate_time_range(self) -> Self:
        if self.ended_at < self.started_at:
            raise ValueError("coverage gap end must not precede start")
        credential_category = self.category.startswith("CREDENTIAL_")
        if credential_category != (self.component == "realtime_credentials"):
            raise ValueError("credential gap category and component must agree")
        if credential_category and self.recovery_mode == "polling":
            raise ValueError("polling cannot recover credential transition coverage")
        return self


class TelemetryCoverageGapEvent(EventEnvelope):
    event_type: Literal["telemetry.coverage_gap"]
    data: TelemetryCoverageGapData


class ProcessResourceUsageEvent(EventEnvelope):
    event_type: Literal["process.resource_usage"]
    data: ProcessResourceUsageData


class SystemStatusEvent(EventEnvelope):
    event_type: Literal["system.status"]
    data: SystemStatusData


class NetworkListenerEvent(EventEnvelope):
    event_type: Literal["network.listener_observed"]
    data: NetworkListenerData


class NetworkListenerTransitionEvent(EventEnvelope):
    event_type: Literal["network.listener_opened", "network.listener_closed"]
    data: NetworkListenerData


class NetworkConnectionEvent(EventEnvelope):
    event_type: Literal["network.connection_observed"]
    data: NetworkConnectionData


class NetworkConnectionTransitionEvent(EventEnvelope):
    event_type: Literal["network.connection_opened", "network.connection_closed"]
    data: NetworkConnectionData


TelemetryEvent = Annotated[
    ProcessStartedEvent
    | ProcessCommandLineObservedEvent
    | ProcessExecObservedEvent
    | ProcessExitedEvent
    | ProcessCredentialsChangedEvent
    | ProcessResourceUsageEvent
    | SystemStatusEvent
    | NetworkListenerEvent
    | NetworkListenerTransitionEvent
    | NetworkConnectionEvent
    | NetworkConnectionTransitionEvent
    | TelemetryCoverageGapEvent,
    Field(discriminator="event_type"),
]


class EventBatchRequest(BaseModel):
    events: list[TelemetryEvent] = Field(min_length=1)


class EventBatchResponse(BaseModel):
    accepted: int
    duplicates: int
