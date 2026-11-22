import json
import struct
from pathlib import Path
from uuid import UUID

import pytest

from aegisx_agent.realtime.protocol import (
    MAX_PAYLOAD_BYTES,
    FatalMessage,
    HealthMessage,
    HelloMessage,
    HelperMessageType,
    HelperProtocolError,
    LifecycleMessage,
    ShutdownAckMessage,
    decode_packet,
    encode_control_message,
    encode_message,
)
from aegisx_agent.realtime.types import KernelEventKind

GOLDEN_PATH = (
    Path(__file__).parents[4] / "components" / "ebpf-helper" / "protocol" / "golden-v1.json"
)
SESSION_ID = UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
BOOT_ID = UUID("11111111-2222-3333-4444-555555555555")


def vectors() -> list[dict[str, object]]:
    document = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    assert document["protocol_version"] == 1
    return document["vectors"]


@pytest.mark.parametrize("vector", vectors(), ids=lambda item: str(item["name"]))
def test_shared_golden_packets_pin_network_order_and_canonical_json(
    vector: dict[str, object],
) -> None:
    message_type = HelperMessageType(int(vector["message_type"]))

    packet = encode_message(message_type, vector["payload"])

    assert packet == bytes.fromhex(str(vector["packet_hex"]))
    assert packet[:4] == b"AGXR"
    assert struct.unpack(">H", packet[4:6]) == (1,)


def test_decode_returns_typed_messages_and_kernel_records() -> None:
    decoded = {
        str(vector["name"]): decode_packet(bytes.fromhex(str(vector["packet_hex"])))
        for vector in vectors()
        if int(vector["message_type"]) <= HelperMessageType.SHUTDOWN_ACK
    }

    assert isinstance(decoded["hello"], HelloMessage)
    assert decoded["hello"].boot_id == BOOT_ID
    assert isinstance(decoded["fork"], LifecycleMessage)
    assert decoded["fork"].record.kind is KernelEventKind.FORK
    assert decoded["exec"].record.kind is KernelEventKind.EXEC
    assert decoded["exit"].record.kind is KernelEventKind.EXIT
    assert isinstance(decoded["health"], HealthMessage)
    assert decoded["health"].lost == 0
    assert isinstance(decoded["fatal"], FatalMessage)
    assert decoded["fatal"].category == "BPF_LOAD_FAILED"
    assert isinstance(decoded["shutdown_ack"], ShutdownAckMessage)


def test_control_packets_match_shared_ack_and_shutdown_vectors() -> None:
    by_name = {str(vector["name"]): vector for vector in vectors()}

    assert encode_control_message(
        HelperMessageType.ACK,
        session_id=SESSION_ID,
        sequence=4,
    ) == bytes.fromhex(str(by_name["ack"]["packet_hex"]))
    assert encode_control_message(
        HelperMessageType.SHUTDOWN_REQUEST,
        session_id=SESSION_ID,
    ) == bytes.fromhex(str(by_name["shutdown_request"]["packet_hex"]))


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda packet: b"BAD!" + packet[4:], "magic"),
        (lambda packet: packet[:4] + b"\x00\x02" + packet[6:], "version"),
        (lambda packet: packet[:6] + b"\xff\xff" + packet[8:], "message type"),
        (lambda packet: packet[:8] + b"\x00\x00\x00\x01" + packet[12:], "length"),
        (lambda packet: packet[:-1], "length"),
        (lambda packet: packet[:12] + b"\xff" + packet[13:], "UTF-8"),
        (lambda packet: packet[:12] + b"!" + packet[13:], "JSON"),
    ],
)
def test_malformed_packet_is_rejected(mutate, match: str) -> None:
    packet = bytes.fromhex(str(vectors()[0]["packet_hex"]))

    with pytest.raises(HelperProtocolError, match=match):
        decode_packet(mutate(packet))


def test_oversized_payload_is_rejected_before_json_processing() -> None:
    packet = struct.pack(">4sHHI", b"AGXR", 1, 1, MAX_PAYLOAD_BYTES + 1) + (
        b"x" * (MAX_PAYLOAD_BYTES + 1)
    )

    with pytest.raises(HelperProtocolError, match="payload"):
        decode_packet(packet)


def test_noncanonical_or_duplicate_json_is_rejected() -> None:
    hello = next(vector for vector in vectors() if vector["name"] == "hello")
    noncanonical = json.dumps(hello["payload"], indent=2).encode()
    noncanonical_packet = struct.pack(">4sHHI", b"AGXR", 1, 1, len(noncanonical)) + noncanonical
    duplicate = b'{"helper_version":"a","helper_version":"b"}'
    duplicate_packet = struct.pack(">4sHHI", b"AGXR", 1, 1, len(duplicate)) + duplicate

    with pytest.raises(HelperProtocolError, match="canonical"):
        decode_packet(noncanonical_packet)
    with pytest.raises(HelperProtocolError, match="canonical"):
        decode_packet(duplicate_packet)


@pytest.mark.parametrize(
    "change",
    [
        {"unexpected": True},
        {"sequence": 0},
        {"sequence": 2**64},
        {"tgid": 0},
        {"pid": 4243},
        {"event_boottime_ns": 1},
    ],
)
def test_invalid_or_unknown_lifecycle_fields_are_rejected(change: dict[str, object]) -> None:
    fork = next(vector for vector in vectors() if vector["name"] == "fork")
    payload = dict(fork["payload"])
    payload.update(change)

    with pytest.raises(HelperProtocolError):
        decode_packet(encode_message(HelperMessageType.PROCESS_FORK, payload))


def test_exec_payload_carries_in_kernel_command_line() -> None:
    exec_vector = next(vector for vector in vectors() if vector["name"] == "exec")
    payload = dict(exec_vector["payload"])
    payload["command_line"] = ["bash", "-c", ": payload"]

    decoded = decode_packet(encode_message(HelperMessageType.PROCESS_EXEC, payload))

    assert isinstance(decoded, LifecycleMessage)
    assert decoded.record.command_line == ("bash", "-c", ": payload")


def test_exec_payload_without_command_line_defaults_empty() -> None:
    exec_vector = next(vector for vector in vectors() if vector["name"] == "exec")

    decoded = decode_packet(encode_message(HelperMessageType.PROCESS_EXEC, exec_vector["payload"]))

    assert isinstance(decoded, LifecycleMessage)
    assert decoded.record.command_line == ()


def test_fatal_category_is_bounded_enum_not_raw_diagnostic() -> None:
    payload = {
        "category": "verifier said " + ("secret " * 100),
        "errno": 1,
        "sequence": 1,
        "session_id": str(SESSION_ID),
    }

    with pytest.raises(HelperProtocolError, match="FATAL"):
        decode_packet(encode_message(HelperMessageType.FATAL, payload))
