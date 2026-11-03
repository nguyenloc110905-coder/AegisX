"""Bounded file-object observations, never a trust or malware verdict."""

from typing import Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
    model_validator,
)


class ExecFileProvenanceData(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    version: int = Field(ge=1, le=2)
    state: Literal["available", "unknown", "unavailable"]
    capture_method: Literal["sched_process_exec_bprm_file"]
    scope: Literal["final_bprm_file"]
    reason: Literal["none", "read_failure", "missing_file", "feature_unavailable"]
    dev_major: int | None = Field(default=None, ge=0, le=2**12 - 1)
    dev_minor: int | None = Field(default=None, ge=0, le=2**20 - 1)
    inode: int | None = Field(default=None, ge=0, le=2**64 - 1)
    file_type: int | None = None
    link_count: int | None = Field(default=None, ge=0, le=2**32 - 1)
    identity_scope: Literal["kernel_inode_superblock"] | None = None
    filesystem_magic: int | None = Field(default=None, ge=0, le=2**64 - 1)

    @model_validator(mode="after")
    def validate_evidence_state(self) -> Self:
        scalars = {"dev_major", "dev_minor", "inode", "file_type", "link_count"}
        if self.version == 1:
            if {"identity_scope", "filesystem_magic"} & self.model_fields_set:
                raise ValueError("legacy v1 provenance cannot acquire v2 identity semantics")
        else:
            if self.identity_scope != "kernel_inode_superblock":
                raise ValueError("v2 provenance requires explicit kernel identity scope")
            scalars.add("filesystem_magic")
        if self.state == "available":
            if self.reason != "none" or any(getattr(self, field) is None for field in scalars):
                raise ValueError("available provenance requires all file scalars and reason none")
            if self.file_type not in {0x1000, 0x2000, 0x4000, 0x6000, 0x8000, 0xA000, 0xC000}:
                raise ValueError("file_type must contain a POSIX file-type tag only")
        else:
            if scalars & self.model_fields_set:
                raise ValueError("unknown or unavailable provenance must omit all file scalars")
            allowed = (
                {"read_failure", "missing_file"}
                if self.state == "unknown"
                else {"feature_unavailable"}
            )
            if self.reason not in allowed:
                raise ValueError("provenance state and reason must agree")
        return self

    @model_serializer(mode="wrap")
    def serialize_evidence(self, handler: SerializerFunctionWrapHandler) -> dict[str, object]:
        data: dict[str, object] = handler(self)
        if self.version == 1:
            data.pop("identity_scope", None)
            data.pop("filesystem_magic", None)
        if self.state != "available":
            for field in (
                "dev_major",
                "dev_minor",
                "inode",
                "file_type",
                "link_count",
                "filesystem_magic",
            ):
                data.pop(field, None)
        return data
