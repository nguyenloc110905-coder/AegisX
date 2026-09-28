import socket
from collections.abc import Sequence
from pathlib import Path

import pytest

from aegisx_agent.realtime.protocol import (
    HelperMessage,
    HelperMessageType,
    HelperProtocolError,
    LifecycleMessage,
    encode_message,
)
from aegisx_agent.realtime.source import (
    PacketTransport,
    RealtimeProcessSource,
    SocketPacketTransport,
)

from .test_protocol import SESSION_ID, vectors


class FakeTransport(PacketTransport):
    def __init__(self, incoming: Sequence[bytes]) -> None:
        self.incoming = list(incoming)
        self.sent: list[bytes] = []
        self.closed = False

    async def receive_packet(self) -> bytes:
        return self.incoming.pop(0)

    async def send_packet(self, packet: bytes) -> None:
        self.sent.append(packet)

    async def close(self) -> None:
        self.closed = True


def packet(name: str) -> bytes:
    vector = next(item for item in vectors() if item["name"] == name)
    return bytes.fromhex(str(vector["packet_hex"]))


@pytest.mark.asyncio
async def test_source_requires_hello_then_exposes_strictly_ordered_messages() -> None:
    transport = FakeTransport([packet("hello"), packet("fork"), packet("exec")])
    source = RealtimeProcessSource(transport)

    hello = await source.start()
    first = await source.receive()
    second = await source.receive()

    assert hello.session_id == SESSION_ID
    assert isinstance(first, LifecycleMessage)
    assert isinstance(second, LifecycleMessage)
    assert first.sequence == 1
    assert second.sequence == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("sequences", [(1, 1), (2, 1), (1, 3), (2**64 - 1, 2**64)])
async def test_duplicate_backward_gap_or_overflow_sequence_closes_session(
    sequences: tuple[int, int],
) -> None:
    fork = next(item for item in vectors() if item["name"] == "fork")
    payloads = []
    for sequence in sequences:
        payload = dict(fork["payload"])
        payload["sequence"] = sequence
        payloads.append(encode_message(HelperMessageType.PROCESS_FORK, payload))
    transport = FakeTransport([packet("hello"), *payloads])
    source = RealtimeProcessSource(transport)
    await source.start()

    with pytest.raises(HelperProtocolError, match="sequence"):
        await source.receive()
        await source.receive()

    assert transport.closed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("session_id", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
        ("boot_id", "22222222-2222-2222-2222-222222222222"),
    ],
)
async def test_session_or_boot_mismatch_closes_source(field: str, value: str) -> None:
    fork = next(item for item in vectors() if item["name"] == "fork")
    payload = dict(fork["payload"])
    payload[field] = value
    transport = FakeTransport(
        [packet("hello"), encode_message(HelperMessageType.PROCESS_FORK, payload)]
    )
    source = RealtimeProcessSource(transport)
    await source.start()

    with pytest.raises(HelperProtocolError, match=field.replace("_", " ")):
        await source.receive()

    assert transport.closed


@pytest.mark.asyncio
async def test_ack_and_shutdown_use_control_protocol_not_stdout() -> None:
    by_name = {str(item["name"]): item for item in vectors()}
    transport = FakeTransport(
        [packet("hello"), packet("fork"), packet("exec"), packet("exit"), packet("health")]
    )
    source = RealtimeProcessSource(transport)
    await source.start()
    messages: list[HelperMessage] = [await source.receive() for _ in range(4)]
    assert isinstance(messages[0], LifecycleMessage)

    await source.acknowledge(messages[-1].sequence)
    await source.stop()

    assert transport.sent == [
        bytes.fromhex(str(by_name["ack"]["packet_hex"])),
        bytes.fromhex(str(by_name["shutdown_request"]["packet_hex"])),
    ]
    assert transport.closed


@pytest.mark.asyncio
async def test_source_refuses_relative_helper_path_before_launch() -> None:
    with pytest.raises(ValueError, match="absolute"):
        await RealtimeProcessSource.launch(Path("relative/helper"))


def test_socket_transport_refuses_stream_or_network_socket() -> None:
    unix_stream, unix_peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(ValueError, match="SOCK_SEQPACKET"):
            SocketPacketTransport(unix_stream)
        with pytest.raises(ValueError, match="AF_UNIX"):
            SocketPacketTransport(tcp_socket)
    finally:
        unix_stream.close()
        unix_peer.close()
        tcp_socket.close()
