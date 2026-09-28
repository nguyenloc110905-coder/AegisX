import json
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from aegisx_agent.realtime.types import KernelEventKind, KernelLifecycleRecord, ProcessIdentity

PROTOCOL_MAGIC = b"AGXR"
PROTOCOL_VERSION = 1
HEADER = struct.Struct(">4sHHI")
MAX_PAYLOAD_BYTES = 16 * 1024
MAX_PACKET_BYTES = HEADER.size + MAX_PAYLOAD_BYTES
MAX_SEQUENCE = 2**64 - 1


class HelperMessageType(IntEnum):
    HELLO = 1
    PROCESS_FORK = 2
    PROCESS_EXEC = 3
    PROCESS_EXIT = 4
    HEALTH = 5
    FATAL = 6
    SHUTDOWN_ACK = 7
    ACK = 100
    SHUTDOWN_REQUEST = 101


class HelperProtocolError(ValueError):
    """Raised when a helper packet cannot prove the v1 protocol contract."""


class _StrictPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class _HelloPayload(_StrictPayload):
    helper_version: Annotated[str, Field(min_length=1, max_length=32)]
    protocol_version: Literal[1]
    boot_id: UUID
    session_id: UUID
    supported_hooks: tuple[
        Literal["sched_process_fork", "sched_process_exec", "sched_process_exit"], ...
    ]

    @field_validator("supported_hooks")
    @classmethod
    def _required_hooks(
        cls,
        value: tuple[
            Literal["sched_process_fork", "sched_process_exec", "sched_process_exit"], ...
        ],
    ) -> tuple[Literal["sched_process_fork", "sched_process_exec", "sched_process_exit"], ...]:
        required = {"sched_process_fork", "sched_process_exec", "sched_process_exit"}
        if len(value) != len(required) or set(value) != required:
            raise ValueError("HELLO must declare each required hook exactly once")
        return value


class _SequencedPayload(_StrictPayload):
    session_id: UUID
    sequence: Annotated[int, Field(gt=0, le=MAX_SEQUENCE)]


class _LifecyclePayload(_SequencedPayload):
    boot_id: UUID
    pid: Annotated[int, Field(gt=0)]
    tgid: Annotated[int, Field(gt=0)]
    parent_tgid: Annotated[int, Field(ge=0)]
    uid: Annotated[int, Field(ge=0)]
    comm: Annotated[str, Field(min_length=1, max_length=256)]
    process_start_boottime_ns: Annotated[int, Field(ge=0)]
    event_boottime_ns: Annotated[int, Field(ge=0)]
    executable: Annotated[str, Field(min_length=1, max_length=4096)] | None = None
    exit_code: int | None = None
    signal: Annotated[int, Field(ge=0)] | None = None


class _HealthPayload(_SequencedPayload):
    boot_id: UUID
    produced: Annotated[int, Field(ge=0)]
    consumed: Annotated[int, Field(ge=0)]
    lost: Annotated[int, Field(ge=0)]
    ring_size: Annotated[int, Field(ge=1024 * 1024, le=64 * 1024 * 1024)]
    heartbeat_boottime_ns: Annotated[int, Field(ge=0)]
    last_lifecycle_sequence: Annotated[int, Field(ge=0, le=MAX_SEQUENCE)]

    @field_validator("ring_size")
    @classmethod
    def _power_of_two(cls, value: int) -> int:
        if value & (value - 1):
            raise ValueError("ring size must be a power of two")
        return value


FatalCategory = Literal[
    "BPF_LOAD_FAILED",
    "BPF_ATTACH_FAILED",
    "PERMISSION_DENIED",
    "UNSUPPORTED",
    "INTERNAL_ERROR",
]


class _FatalPayload(_SequencedPayload):
    category: FatalCategory
    errno: Annotated[int, Field(ge=0, le=4095)] | None = None


class _ShutdownAckPayload(_SequencedPayload):
    pass


@dataclass(frozen=True, slots=True)
class HelloMessage:
    helper_version: str
    boot_id: UUID
    session_id: UUID
    supported_hooks: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class LifecycleMessage:
    session_id: UUID
    sequence: int
    record: KernelLifecycleRecord

    @property
    def boot_id(self) -> UUID:
        return self.record.identity.boot_id


@dataclass(frozen=True, slots=True)
class HealthMessage:
    session_id: UUID
    boot_id: UUID
    sequence: int
    produced: int
    consumed: int
    lost: int
    ring_size: int
    heartbeat_boottime_ns: int
    last_lifecycle_sequence: int


@dataclass(frozen=True, slots=True)
class FatalMessage:
    session_id: UUID
    sequence: int
    category: FatalCategory
    errno: int | None


@dataclass(frozen=True, slots=True)
class ShutdownAckMessage:
    session_id: UUID
    sequence: int


type HelperMessage = (
    HelloMessage | LifecycleMessage | HealthMessage | FatalMessage | ShutdownAckMessage
)


def _canonical_payload(payload: Mapping[str, object]) -> bytes:
    try:
        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise HelperProtocolError("payload is not canonical JSON data") from error
    if len(encoded) > MAX_PAYLOAD_BYTES:
        raise HelperProtocolError("payload exceeds 16 KiB")
    return encoded


def encode_message(
    message_type: HelperMessageType,
    payload: Mapping[str, object] | object,
) -> bytes:
    if not isinstance(payload, Mapping):
        raise HelperProtocolError("payload must be a JSON object")
    encoded = _canonical_payload(payload)
    return HEADER.pack(PROTOCOL_MAGIC, PROTOCOL_VERSION, int(message_type), len(encoded)) + encoded


def encode_control_message(
    message_type: HelperMessageType,
    *,
    session_id: UUID,
    sequence: int | None = None,
) -> bytes:
    if message_type is HelperMessageType.ACK:
        if sequence is None or sequence <= 0 or sequence > MAX_SEQUENCE:
            raise HelperProtocolError("ACK requires a valid sequence")
        return encode_message(
            message_type,
            {"sequence": sequence, "session_id": str(session_id)},
        )
    if message_type is HelperMessageType.SHUTDOWN_REQUEST:
        if sequence is not None:
            raise HelperProtocolError("shutdown request does not accept a sequence")
        return encode_message(message_type, {"session_id": str(session_id)})
    raise HelperProtocolError("unsupported agent control message type")


def _validated_payload[Payload: BaseModel](model: type[Payload], raw_payload: bytes) -> Payload:
    try:
        return model.model_validate_json(raw_payload)
    except ValidationError as error:
        raise HelperProtocolError("message payload failed schema validation") from error


def _lifecycle_message(message_type: HelperMessageType, raw_payload: bytes) -> LifecycleMessage:
    payload = _validated_payload(_LifecyclePayload, raw_payload)
    kind = {
        HelperMessageType.PROCESS_FORK: KernelEventKind.FORK,
        HelperMessageType.PROCESS_EXEC: KernelEventKind.EXEC,
        HelperMessageType.PROCESS_EXIT: KernelEventKind.EXIT,
    }[message_type]
    try:
        record = KernelLifecycleRecord(
            kind=kind,
            identity=ProcessIdentity(
                boot_id=payload.boot_id,
                tgid=payload.tgid,
                process_start_boottime_ns=payload.process_start_boottime_ns,
            ),
            event_boottime_ns=payload.event_boottime_ns,
            pid=payload.pid,
            parent_tgid=payload.parent_tgid,
            uid=payload.uid,
            comm=payload.comm,
            executable=payload.executable,
            exit_code=payload.exit_code,
            signal=payload.signal,
        )
    except ValueError as error:
        raise HelperProtocolError("lifecycle identity is invalid") from error
    return LifecycleMessage(session_id=payload.session_id, sequence=payload.sequence, record=record)


def decode_packet(packet: bytes) -> HelperMessage:
    if len(packet) < HEADER.size:
        raise HelperProtocolError("packet is shorter than header length")
    magic, version, raw_message_type, payload_length = HEADER.unpack_from(packet)
    if magic != PROTOCOL_MAGIC:
        raise HelperProtocolError("invalid protocol magic")
    if version != PROTOCOL_VERSION:
        raise HelperProtocolError("unsupported protocol version")
    try:
        message_type = HelperMessageType(raw_message_type)
    except ValueError as error:
        raise HelperProtocolError("unknown message type") from error
    if message_type in {HelperMessageType.ACK, HelperMessageType.SHUTDOWN_REQUEST}:
        raise HelperProtocolError("agent control message received from helper")
    if payload_length > MAX_PAYLOAD_BYTES:
        raise HelperProtocolError("payload exceeds 16 KiB")
    if len(packet) != HEADER.size + payload_length:
        raise HelperProtocolError("packet length does not match payload length")
    raw_payload = packet[HEADER.size :]
    try:
        decoded_text = raw_payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise HelperProtocolError("payload is not valid UTF-8") from error
    try:
        decoded_json = json.loads(decoded_text)
    except json.JSONDecodeError as error:
        raise HelperProtocolError("payload is not valid JSON") from error
    if not isinstance(decoded_json, dict):
        raise HelperProtocolError("payload JSON must be an object")
    if _canonical_payload(decoded_json) != raw_payload:
        raise HelperProtocolError("payload JSON is not canonical")

    if message_type is HelperMessageType.HELLO:
        hello_payload = _validated_payload(_HelloPayload, raw_payload)
        return HelloMessage(
            helper_version=hello_payload.helper_version,
            boot_id=hello_payload.boot_id,
            session_id=hello_payload.session_id,
            supported_hooks=tuple(hello_payload.supported_hooks),
        )
    if message_type in {
        HelperMessageType.PROCESS_FORK,
        HelperMessageType.PROCESS_EXEC,
        HelperMessageType.PROCESS_EXIT,
    }:
        return _lifecycle_message(message_type, raw_payload)
    if message_type is HelperMessageType.HEALTH:
        health_payload = _validated_payload(_HealthPayload, raw_payload)
        return HealthMessage(**health_payload.model_dump())
    if message_type is HelperMessageType.FATAL:
        try:
            fatal_payload = _validated_payload(_FatalPayload, raw_payload)
        except HelperProtocolError as error:
            raise HelperProtocolError("FATAL payload failed schema validation") from error
        return FatalMessage(**fatal_payload.model_dump())
    shutdown_payload = _validated_payload(_ShutdownAckPayload, raw_payload)
    return ShutdownAckMessage(**shutdown_payload.model_dump())
