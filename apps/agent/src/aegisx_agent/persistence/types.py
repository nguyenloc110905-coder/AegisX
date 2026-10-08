import unicodedata
from collections.abc import Mapping
from datetime import datetime
from types import MappingProxyType
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_serializer,
    field_validator,
    model_validator,
)

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_ENTRIES = 4096
MAX_FILE_BYTES = 256 * 1024
MAX_READ_BYTES = 16 * 1024 * 1024
MAX_SCAN_NS = 5_000_000_000
ScopeId = Literal["systemd_system", "cron_system_file", "cron_system_directory"]
FailureCategory = Literal[
    "MISSING_ROOT",
    "UNREADABLE",
    "UNSAFE_ENTRY",
    "SCAN_RACE",
    "LIMIT_EXCEEDED",
    "SCAN_TIMEOUT",
    "INVALID_ENCODING",
    "INTERNAL_ERROR",
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Fingerprint(StrictModel):
    kind: Literal["regular", "symlink"]
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    mode: Annotated[int, Field(ge=0, le=0o7777)] | None
    uid: Annotated[int, Field(ge=0, le=2**32 - 1)] | None
    gid: Annotated[int, Field(ge=0, le=2**32 - 1)] | None
    size_bytes: Annotated[int, Field(ge=0, le=MAX_FILE_BYTES)] | None

    @model_validator(mode="after")
    def coherent_kind(self) -> Self:
        values = (self.mode, self.uid, self.gid, self.size_bytes)
        if self.kind == "regular" and any(value is None for value in values):
            raise ValueError("regular fingerprint requires all metadata")
        if self.kind == "symlink" and any(value is not None for value in values):
            raise ValueError("link fingerprint retains only kind and link-byte hash")
        return self


class ScopeSnapshot(StrictModel):
    scope_id: ScopeId
    family: Literal["systemd", "cron"]
    root_id: ScopeId
    scan_id: UUID
    boot_id: UUID
    started_at: datetime
    ended_at: datetime
    started_monotonic_ns: Annotated[int, Field(ge=0, le=2**63 - 1)]
    ended_monotonic_ns: Annotated[int, Field(ge=0, le=2**63 - 1)]
    collector_policy_version: Literal[1]
    complete: bool
    failure_category: FailureCategory | None
    entries: Mapping[str, Fingerprint]

    @field_serializer("entries")
    def serialize_entries(self, value: Mapping[str, Fingerprint]) -> dict[str, Fingerprint]:
        return dict(value)

    @field_validator("collector_policy_version", mode="before")
    @classmethod
    def integer_policy(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("policy version must be an integer")
        return value

    @field_validator("started_at", "ended_at")
    @classmethod
    def aware_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("scan timestamp must be aware")
        return value

    @model_validator(mode="after")
    def coherent_snapshot(self) -> Self:
        if self.root_id != self.scope_id:
            raise ValueError("scope and root must match")
        expected_family = "systemd" if self.scope_id == "systemd_system" else "cron"
        if self.family != expected_family:
            raise ValueError("scope and family must match")
        duration = self.ended_monotonic_ns - self.started_monotonic_ns
        if duration < 0 or (self.complete and duration > MAX_SCAN_NS):
            raise ValueError("invalid complete scan interval")
        if self.ended_at < self.started_at:
            raise ValueError("scan wall clock regressed")
        if self.complete != (self.failure_category is None):
            raise ValueError("completeness and failure category conflict")
        if not self.complete and self.entries:
            raise ValueError("incomplete scope must not carry partial entries")
        if len(self.entries) > MAX_ENTRIES:
            raise ValueError("too many entries")
        for path in self.entries:
            parts = path.split("/")
            if (
                len(path.encode("utf-8")) > 4096
                or len(parts) > 4
                or any(part in {"", ".", ".."} for part in parts)
                or any(unicodedata.category(char).startswith("C") for char in path)
            ):
                raise ValueError("unsafe relative configuration path")
            fingerprint = self.entries[path]
            if self.scope_id == "cron_system_file":
                supported = path == "crontab" and fingerprint.kind == "regular"
            elif self.scope_id == "cron_system_directory":
                supported = len(parts) == 1 and fingerprint.kind == "regular"
            else:
                supported = (len(parts) == 1 and path.endswith((".service", ".timer"))) or (
                    len(parts) == 2
                    and (
                        parts[0].endswith((".wants", ".requires"))
                        or (
                            parts[0].endswith((".service.d", ".timer.d"))
                            and parts[1].endswith(".conf")
                        )
                    )
                )
            if not supported:
                raise ValueError("entry outside declared scope coverage")
        object.__setattr__(self, "entries", MappingProxyType(dict(self.entries)))
        return self


class SnapshotResponse(StrictModel):
    protocol_version: Literal[1]
    helper_version: Annotated[str, Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$", max_length=32)]
    session_id: UUID
    scopes: tuple[ScopeSnapshot, ...]

    @field_validator("protocol_version", mode="before")
    @classmethod
    def integer_protocol(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("protocol version must be an integer")
        return value

    @model_validator(mode="after")
    def coherent_response(self) -> Self:
        expected = {"systemd_system", "cron_system_file", "cron_system_directory"}
        if len(self.scopes) != 3 or {s.scope_id for s in self.scopes} != expected:
            raise ValueError("each declared scope must appear exactly once")
        if len({(s.scan_id, s.boot_id) for s in self.scopes}) != 1:
            raise ValueError("mixed scan or boot identity")
        if sum(len(s.entries) for s in self.scopes) > MAX_ENTRIES:
            raise ValueError("aggregate entry limit exceeded")
        if sum(f.size_bytes or 0 for s in self.scopes for f in s.entries.values()) > MAX_READ_BYTES:
            raise ValueError("aggregate file limit exceeded")
        return self
