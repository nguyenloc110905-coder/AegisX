import json
from pathlib import Path

import pytest

from aegisx_agent.realtime.protocol import (
    CredentialMessage,
    HealthMessage,
    HelloMessage,
    HelperProtocolError,
    decode_packet,
)

GOLDEN = Path(__file__).parents[4] / "components/ebpf-helper/protocol/golden-v2.json"
VECTORS = json.loads(GOLDEN.read_text())["vectors"]


@pytest.mark.parametrize(
    "vector", [v for v in VECTORS if v["message_type"] < 100], ids=lambda v: v["name"]
)
def test_v2_helper_packets_are_explicit_and_strict(vector: dict) -> None:
    packet = bytes.fromhex(vector["packet_hex"])
    with pytest.raises(HelperProtocolError, match="version"):
        decode_packet(packet)
    message = decode_packet(packet, expected_version=2)
    if vector["message_type"] == 1:
        assert isinstance(message, HelloMessage)
        assert message.protocol_version == 2
        assert message.credentials.requested is True
    elif vector["message_type"] == 8:
        assert isinstance(message, CredentialMessage)
        assert message.record.tgid == 42 and message.record.tid == 43
        assert message.record.before.euid == 1000 and message.record.after.euid == 0
    elif vector["message_type"] == 5:
        assert isinstance(message, HealthMessage)
        assert message.produced == 3 and message.consumed == 3
        assert message.credentials.produced == 1 and message.credentials.consumed == 1


@pytest.mark.parametrize(
    "change",
    [
        {"state": "active", "reason": "unsupported"},
        {"state": "active", "capture_errors": 1},
        {"consumed": 2},
        {"last_credential_sequence": 2},
        {"ring_size": 2097152},
        {"state": "failed", "reason": None},
        {"lost": True},
        {"extra": True},
    ],
)
def test_inconsistent_or_malformed_credential_health_is_rejected(change: dict) -> None:
    from aegisx_agent.realtime.protocol import HelperMessageType, encode_message

    payload = next(v["payload"] for v in VECTORS if v["name"] == "health_components_separate")
    payload = json.loads(json.dumps(payload))
    payload["credentials"].update(change)
    with pytest.raises(HelperProtocolError):
        decode_packet(
            encode_message(HelperMessageType.HEALTH, payload, version=2), expected_version=2
        )


def test_v2_controls_echo_the_session_version() -> None:
    from uuid import UUID

    from aegisx_agent.realtime.protocol import HelperMessageType, encode_control_message

    for vector in VECTORS:
        if vector["message_type"] not in {100, 101}:
            continue
        payload = vector["payload"]
        encoded = encode_control_message(
            HelperMessageType(vector["message_type"]),
            session_id=UUID(payload["session_id"]),
            sequence=payload.get("sequence"),
            version=2,
        )
        assert encoded == bytes.fromhex(vector["packet_hex"])
