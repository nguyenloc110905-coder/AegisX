import hashlib
import json
import stat
from datetime import datetime
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegisx_agent.realtime.coordinator import RealtimeMode

CONSENT_RECEIPT_VERSION = 1


class ConsentReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(ge=1)
    consented_at: datetime
    helper_path: Path
    helper_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @field_validator("version")
    @classmethod
    def require_current_version(cls, value: int) -> int:
        if value != CONSENT_RECEIPT_VERSION:
            raise ValueError("unsupported consent receipt version")
        return value

    @field_validator("consented_at")
    @classmethod
    def require_aware_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("consent timestamp must be timezone-aware")
        return value

    @field_validator("helper_path")
    @classmethod
    def require_absolute_helper_path(cls, value: Path) -> Path:
        if not value.is_absolute():
            raise ValueError("receipt helper path must be absolute")
        return value


class RealtimeConfiguration(Protocol):
    realtime_mode: RealtimeMode
    ebpf_helper_path: Path


def load_consent_receipt(path: Path) -> ConsentReceipt | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return ConsentReceipt.model_validate(payload)
    except (OSError, ValueError, TypeError):
        return None


def resolve_realtime_mode(
    settings: RealtimeConfiguration,
    receipt: ConsentReceipt | None,
) -> RealtimeMode:
    if settings.realtime_mode is not RealtimeMode.AUTO:
        return settings.realtime_mode
    if receipt is None or receipt.helper_path != settings.ebpf_helper_path:
        return RealtimeMode.OFF
    try:
        details = settings.ebpf_helper_path.lstat()
        if not stat.S_ISREG(details.st_mode) or stat.S_ISLNK(details.st_mode):
            return RealtimeMode.OFF
        digest = hashlib.sha256()
        with settings.ebpf_helper_path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        if digest.hexdigest() != receipt.helper_sha256:
            return RealtimeMode.OFF
    except OSError:
        return RealtimeMode.OFF
    return RealtimeMode.AUTO


__all__ = [
    "CONSENT_RECEIPT_VERSION",
    "ConsentReceipt",
    "load_consent_receipt",
    "resolve_realtime_mode",
]
