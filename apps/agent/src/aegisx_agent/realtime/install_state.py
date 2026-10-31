import hashlib
import json
import os
import stat
import struct
from datetime import datetime
from pathlib import Path
from typing import Literal, Protocol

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


class CredentialConfiguration(RealtimeConfiguration, Protocol):
    credential_telemetry: bool


class ProvenanceConfiguration(RealtimeConfiguration, Protocol):
    exec_provenance: bool


class ProvenanceConsentReceipt(ConsentReceipt):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    feature: Literal["exec_file_provenance"]


def provenance_receipt_path() -> Path:
    # Unlike the older user-owned lifecycle/credential receipts, this new
    # consent is root-owned in a root-controlled, per-invoking-user directory.
    return Path("/var/lib/aegisx/consent") / str(os.getuid()) / "exec-provenance-consent.json"


def _open_root_controlled(path: Path) -> int:
    if not path.is_absolute():
        raise ValueError("trusted artifact path must be absolute")
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("trusted artifact parent is unsafe")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o6022:
            raise ValueError("trusted artifact owner/mode is unsafe")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _unique_receipt_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("ambiguous duplicate receipt field")
        result[key] = value
    return result


def resolve_provenance_capture(settings: ProvenanceConfiguration) -> bool:
    if not settings.exec_provenance or settings.realtime_mode is RealtimeMode.OFF:
        return False
    try:
        descriptor = _open_root_controlled(provenance_receipt_path())
        with os.fdopen(descriptor, "rb") as stream:
            raw = stream.read(4097)
        if len(raw) > 4096:
            return False
        # Pydantic's JSON decoder uses last-value-wins for duplicate keys.
        # Refuse ambiguous authorization before its typed JSON conversions.
        json.loads(raw, object_pairs_hook=_unique_receipt_fields)
        receipt = ProvenanceConsentReceipt.model_validate_json(raw)
        if receipt.helper_path != settings.ebpf_helper_path:
            return False
        descriptor = _open_root_controlled(settings.ebpf_helper_path)
        with os.fdopen(descriptor, "rb") as stream:
            if not os.access(settings.ebpf_helper_path, os.X_OK):
                return False
            if not _exact_credential_capabilities(
                os.getxattr(stream.fileno(), "security.capability")
            ):
                return False
            digest = hashlib.sha256()
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        return digest.hexdigest() == receipt.helper_sha256
    except (OSError, ValueError, TypeError):
        return False


class CredentialConsentReceipt(ConsentReceipt):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    feature: Literal["credential_changes"]


def load_credential_consent_receipt(path: Path) -> CredentialConsentReceipt | None:
    try:
        return CredentialConsentReceipt.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None


def _exact_credential_capabilities(raw: bytes) -> bool:
    if len(raw) not in {20, 24}:
        return False
    magic, low, inherit_low, high, inherit_high = struct.unpack("<IIIII", raw[:20])
    revision = magic & 0xFF000000
    if (magic & 0xFFFFFF) != 1 or (low, inherit_low, high, inherit_high) != (0, 0, 0xC0, 0):
        return False
    if revision == 0x02000000:
        return len(raw) == 20
    if revision == 0x03000000:
        return len(raw) == 24 and struct.unpack("<I", raw[20:])[0] == 0
    return False


def resolve_credential_capture(
    settings: CredentialConfiguration, receipt: CredentialConsentReceipt | None
) -> bool:
    if not settings.credential_telemetry or settings.realtime_mode is RealtimeMode.OFF:
        return False
    if receipt is None or receipt.helper_path != settings.ebpf_helper_path:
        return False
    try:
        for parent in settings.ebpf_helper_path.parents:
            details = parent.lstat()
            if not stat.S_ISDIR(details.st_mode) or details.st_uid != 0 or details.st_mode & 0o022:
                return False
        descriptor = os.open(settings.ebpf_helper_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as stream:
            details = os.fstat(stream.fileno())
            if not stat.S_ISREG(details.st_mode) or details.st_uid != 0 or details.st_mode & 0o022:
                return False
            if not _exact_credential_capabilities(
                os.getxattr(stream.fileno(), "security.capability")
            ):
                return False
            digest = hashlib.sha256()
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
            return digest.hexdigest() == receipt.helper_sha256
    except OSError:
        return False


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
