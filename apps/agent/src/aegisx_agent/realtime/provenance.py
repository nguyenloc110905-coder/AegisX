"""Explicitly scoped kernel file context, never portable userspace identity."""

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

type Counter = Annotated[int, Field(ge=0, le=2**64 - 1)]


class ProvenanceStartupStatus(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    requested: bool
    state: Literal["active", "unavailable"]
    capture_mode: Literal["enriched", "legacy"]
    reason: Literal["unsupported", "permission_denied", "start_failure"] | None

    @model_validator(mode="after")
    def valid_startup(self) -> Self:
        if (
            not self.requested
            or (
                self.state == "active"
                and (self.capture_mode != "enriched" or self.reason is not None)
            )
            or (
                self.state == "unavailable"
                and (self.capture_mode != "legacy" or self.reason is None)
            )
        ):
            raise ValueError("provenance startup state/mode/reason mismatch")
        return self


class ProvenanceCoverageStatus(ProvenanceStartupStatus):
    attempted: Counter
    available: Counter
    unknown: Counter

    @model_validator(mode="after")
    def valid_counters(self) -> Self:
        if self.attempted != self.available + self.unknown:
            raise ValueError("provenance counters must account for consumed enriched execs")
        if self.capture_mode == "legacy" and self.attempted:
            raise ValueError("legacy capture cannot claim enriched records")
        return self


class ExecFileProvenance(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    version: Literal[2]
    state: Literal["available", "unknown", "unavailable"]
    capture_method: Literal["sched_process_exec_bprm_file"]
    scope: Literal["final_bprm_file"]
    identity_scope: Literal["kernel_inode_superblock"]
    reason: Literal["none", "read_failure", "missing_file", "feature_unavailable"]
    dev_major: Annotated[int, Field(ge=0, le=2**12 - 1)] | None = None
    dev_minor: Annotated[int, Field(ge=0, le=2**20 - 1)] | None = None
    inode: Counter | None = None
    file_type: int | None = None
    link_count: Annotated[int, Field(ge=0, le=2**32 - 1)] | None = None
    filesystem_magic: Counter | None = None

    @field_validator("version", mode="before")
    @classmethod
    def integer_version(cls, value: object) -> object:
        if type(value) is not int:
            raise ValueError("version must be an integer")
        return value

    @model_validator(mode="after")
    def valid_evidence(self) -> Self:
        scalars = {"dev_major", "dev_minor", "inode", "file_type", "link_count", "filesystem_magic"}
        if self.state == "available":
            if self.reason != "none" or any(getattr(self, key) is None for key in scalars):
                raise ValueError("available provenance requires complete file context")
            if self.file_type not in {0x1000, 0x2000, 0x4000, 0x6000, 0x8000, 0xA000, 0xC000}:
                raise ValueError("file_type requires only a POSIX type tag")
        else:
            if scalars & self.model_fields_set:
                raise ValueError("absent evidence must omit all scalars, including null")
            reasons = (
                {"read_failure", "missing_file"}
                if self.state == "unknown"
                else {"feature_unavailable"}
            )
            if self.reason not in reasons:
                raise ValueError("provenance state/reason mismatch")
        return self
