import json

import pytest

from aegisx_agent.realtime.protocol import (
    CredentialMessage,
    HelperMessageType,
    HelperProtocolError,
    encode_message,
)
from aegisx_agent.realtime.source import RealtimeProcessSource

from .test_credentials_protocol import VECTORS
from .test_source import FakeTransport


def v2_packet(name: str, **changes: object) -> bytes:
    vector = next(v for v in VECTORS if v["name"] == name)
    payload = json.loads(json.dumps(vector["payload"]))
    payload.update(changes)
    return encode_message(HelperMessageType(vector["message_type"]), payload, version=2)


@pytest.mark.asyncio
async def test_v2_source_preserves_session_sequence_and_control_version() -> None:
    transport = FakeTransport(
        [
            v2_packet("hello_credentials_active"),
            v2_packet("credential_nonleader"),
            v2_packet("health_components_separate", produced=0, consumed=0),
            v2_packet("shutdown_ack", sequence=3),
        ]
    )
    source = RealtimeProcessSource(transport, credentials=True)
    await source.start()
    item = await source.receive()
    assert isinstance(item, CredentialMessage) and item.record.tid == 43
    await source.acknowledge(1)
    await source.receive()
    await source.acknowledge(2)
    await source.stop()
    assert all(packet[4:6] == b"\x00\x02" for packet in transport.sent)
    assert transport.closed


@pytest.mark.asyncio
@pytest.mark.parametrize("hello", ["hello_credentials_unavailable", "hello_credentials_active"])
async def test_unavailable_component_or_wrong_boot_cannot_emit_credential_evidence(
    hello: str,
) -> None:
    changes = (
        {} if hello.endswith("unavailable") else {"boot_id": "99999999-2222-3333-4444-555555555555"}
    )
    transport = FakeTransport([v2_packet(hello), v2_packet("credential_nonleader", **changes)])
    source = RealtimeProcessSource(transport, credentials=True)
    await source.start()
    with pytest.raises(HelperProtocolError):
        await source.receive()
    assert transport.closed


@pytest.mark.asyncio
async def test_credential_health_cannot_ack_nonexistent_consumption() -> None:
    transport = FakeTransport(
        [v2_packet("hello_credentials_active"), v2_packet("health_components_separate", sequence=1)]
    )
    source = RealtimeProcessSource(transport, credentials=True)
    await source.start()
    with pytest.raises(HelperProtocolError):
        await source.receive()
    assert transport.closed
