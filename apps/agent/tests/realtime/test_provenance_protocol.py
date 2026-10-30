import json
from pathlib import Path
from uuid import UUID

import pytest

from aegisx_agent.realtime.protocol import (
    HealthMessage,
    HelloMessage,
    HelperMessageType,
    HelperProtocolError,
    LifecycleMessage,
    decode_packet,
    encode_control_message,
    encode_message,
)

from .test_provenance import available

ROOT = Path(__file__).parents[4] / "components/ebpf-helper/protocol"


def legacy(name: str, version: int = 1) -> dict:
    vectors = json.loads((ROOT / f"golden-v{version}.json").read_text())["vectors"]
    return next(v["payload"] for v in vectors if v["name"] == name)


def startup() -> dict:
    return {"requested": True, "state": "active", "capture_mode": "enriched", "reason": None}


def coverage() -> dict:
    return {**startup(), "attempted": 1, "available": 1, "unknown": 0}


def v3(name: str, credentials: bool = False) -> dict:
    payload = legacy(name)
    if name == "hello":
        payload.update(
            protocol_version=3,
            provenance=startup(),
            credentials=legacy("hello_credentials_active", 2)["credentials"]
            if credentials
            else None,
        )
    elif name == "health":
        payload.update(
            provenance=coverage(),
            credentials=legacy("health_components_separate", 2)["credentials"]
            if credentials
            else None,
        )
        if credentials:
            payload["sequence"] = 10
    elif name == "exec":
        payload["exec_file_provenance"] = available()
    return payload


def decode(kind: HelperMessageType, payload: dict):
    return decode_packet(encode_message(kind, payload, version=3), expected_version=3)


@pytest.mark.parametrize("credentials", [False, True])
def test_v3_hello_and_health_keep_features_separate(credentials: bool) -> None:
    hello = decode(HelperMessageType.HELLO, v3("hello", credentials))
    health = decode(HelperMessageType.HEALTH, v3("health", credentials))
    assert isinstance(hello, HelloMessage) and hello.protocol_version == 3
    assert hello.provenance.capture_mode == "enriched"
    assert (hello.credentials is not None) is credentials
    assert isinstance(health, HealthMessage) and health.provenance.attempted == 1
    assert health.provenance.available == 1 and health.provenance.unknown == 0
    assert (health.credentials is not None) is credentials


def test_v3_exec_carries_typed_context_but_fork_exit_do_not() -> None:
    message = decode(HelperMessageType.PROCESS_EXEC, v3("exec"))
    assert isinstance(message, LifecycleMessage)
    assert message.record.exec_file_provenance.model_dump(exclude_none=True) == available()
    for name, kind in [
        ("fork", HelperMessageType.PROCESS_FORK),
        ("exit", HelperMessageType.PROCESS_EXIT),
    ]:
        assert decode(kind, v3(name)).record.exec_file_provenance is None
        for bad in (None, available()):
            with pytest.raises(HelperProtocolError):
                decode(kind, {**v3(name), "exec_file_provenance": bad})


@pytest.mark.parametrize(
    "change",
    [
        {"state": "active", "capture_mode": "legacy"},
        {"reason": "unsupported"},
        {"requested": False},
        {"requested": 1},
        {"extra": 1},
        {"state": "unavailable", "capture_mode": "legacy", "reason": None},
    ],
)
def test_v3_rejects_inconsistent_startup(change: dict) -> None:
    payload = v3("hello")
    payload["provenance"].update(change)
    with pytest.raises(HelperProtocolError):
        decode(HelperMessageType.HELLO, payload)


@pytest.mark.parametrize(
    "change",
    [
        {"attempted": 2},
        {"available": True},
        {"unknown": -1},
        {"attempted": 2**64},
        {"state": "unavailable", "capture_mode": "legacy", "reason": "unsupported"},
    ],
)
def test_v3_rejects_inconsistent_health(change: dict) -> None:
    payload = v3("health")
    payload["provenance"].update(change)
    with pytest.raises(HelperProtocolError):
        decode(HelperMessageType.HEALTH, payload)


@pytest.mark.parametrize(
    "name,kind", [("hello", HelperMessageType.HELLO), ("health", HelperMessageType.HEALTH)]
)
def test_v3_requires_explicit_provenance_and_nullable_credentials(name, kind) -> None:
    for key in ("provenance", "credentials"):
        payload = v3(name)
        del payload[key]
        with pytest.raises(HelperProtocolError):
            decode(kind, payload)
    with pytest.raises(HelperProtocolError):
        decode(kind, {**v3(name), "provenance": None})


def test_v3_exec_requires_metadata_and_rejects_legacy_v1_metadata() -> None:
    for bad in (None, {**available(), "version": 1}, {**available(), "inode": True}):
        with pytest.raises(HelperProtocolError):
            decode(HelperMessageType.PROCESS_EXEC, {**v3("exec"), "exec_file_provenance": bad})
    with pytest.raises(HelperProtocolError):
        decode(HelperMessageType.PROCESS_EXEC, legacy("exec"))


def test_v3_does_not_silently_negotiate_or_downgrade() -> None:
    packet = encode_message(HelperMessageType.PROCESS_EXEC, v3("exec"), version=3)
    for expected in (1, 2):
        with pytest.raises(HelperProtocolError, match="version"):
            decode_packet(packet, expected_version=expected)
    for version in (1, 2):
        with pytest.raises(HelperProtocolError, match="version"):
            decode_packet(
                encode_message(HelperMessageType.PROCESS_EXEC, legacy("exec"), version=version),
                expected_version=3,
            )


def test_v3_hello_rejects_float_version_in_json() -> None:
    with pytest.raises(HelperProtocolError):
        decode(HelperMessageType.HELLO, {**v3("hello"), "protocol_version": 3.0})


def test_v3_controls_pin_header_and_session_not_a_separate_sequence() -> None:
    packet = encode_control_message(
        HelperMessageType.ACK,
        session_id=UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        sequence=4,
        version=3,
    )
    assert packet[:12] == b"AGXR\x00\x03\x00\x64\x00\x00\x00\x42"
    assert packet[12:] == b'{"sequence":4,"session_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}'


@pytest.mark.parametrize(
    "vector", json.loads((ROOT / "golden-v3.json").read_text())["vectors"], ids=lambda v: v["name"]
)
def test_shared_v3_vectors_pin_cross_language_bytes(vector: dict) -> None:
    kind = HelperMessageType(vector["message_type"])
    packet = bytes.fromhex(vector["packet_hex"])
    assert encode_message(kind, vector["payload"], version=3) == packet
    if vector["message_type"] < 100:
        decode_packet(packet, expected_version=3)
