import asyncio
import socket
from collections.abc import Sequence
from pathlib import Path

import pytest

from aegisx_agent.realtime import source as source_module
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


class FakeProcess:
    def __init__(self) -> None:
        self.terminated = False
        self.waited = False

    def terminate(self) -> None:
        self.terminated = True

    async def wait(self) -> int:
        self.waited = True
        return 0


class HangingWaitProcess(FakeProcess):
    async def wait(self) -> int:
        self.waited = True
        await asyncio.Future()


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
    shutdown = next(item for item in vectors() if item["name"] == "shutdown_ack")
    shutdown_payload = dict(shutdown["payload"])
    shutdown_payload["sequence"] = 5
    transport = FakeTransport(
        [
            packet("hello"),
            packet("fork"),
            packet("exec"),
            packet("exit"),
            packet("health"),
            encode_message(HelperMessageType.SHUTDOWN_ACK, shutdown_payload),
        ]
    )
    process = FakeProcess()
    source = RealtimeProcessSource(transport, process)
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
    assert process.waited is True
    assert process.terminated is False


@pytest.mark.asyncio
async def test_cancelled_graceful_shutdown_force_closes_and_terminates_helper() -> None:
    shutdown = next(item for item in vectors() if item["name"] == "shutdown_ack")
    shutdown_payload = dict(shutdown["payload"])
    shutdown_payload["sequence"] = 1
    transport = FakeTransport(
        [
            packet("hello"),
            encode_message(HelperMessageType.SHUTDOWN_ACK, shutdown_payload),
        ]
    )
    process = HangingWaitProcess()
    source = RealtimeProcessSource(transport, process)
    await source.start()
    stopping = asyncio.create_task(source.stop())
    while not process.waited:
        await asyncio.sleep(0)

    stopping.cancel()
    with pytest.raises(asyncio.CancelledError):
        await stopping

    assert transport.closed is True
    assert process.terminated is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "credentials,provenance", [(False, False), (False, True), (True, False), (True, True)]
)
async def test_launcher_passes_only_fixed_helper_configuration(
    monkeypatch: pytest.MonkeyPatch,
    credentials: bool,
    provenance: bool,
) -> None:
    captured: dict[str, object] = {}

    async def fake_create_subprocess_exec(*args: object, **kwargs: object) -> object:
        captured["args"] = args
        captured["kwargs"] = kwargs
        return object()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)
    await source_module._launch_process(
        Path("/fixed/helper"), 7, 4 * 1024 * 1024, 2.5, credentials, provenance
    )

    assert captured["args"] == ("/fixed/helper",)
    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    expected = {
        "AEGISX_EBPF_HEARTBEAT_SECONDS": "2.5",
        "AEGISX_EBPF_RING_BYTES": str(4 * 1024 * 1024),
        "AEGISX_HELPER_FD": "7",
    }
    if credentials:
        expected["AEGISX_EBPF_CREDENTIALS"] = "1"
    if provenance:
        expected["AEGISX_EBPF_EXEC_PROVENANCE"] = "1"
    assert kwargs["env"] == expected
    assert kwargs["pass_fds"] == (7,)


@pytest.mark.asyncio
async def test_source_refuses_relative_helper_path_before_launch() -> None:
    with pytest.raises(ValueError, match="absolute"):
        await RealtimeProcessSource.launch(Path("relative/helper"))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("ring_bytes", "heartbeat_seconds", "message"),
    [
        (3 * 1024 * 1024, 5.0, "ring size"),
        (8 * 1024 * 1024, 0.5, "heartbeat"),
        (8 * 1024 * 1024, float("nan"), "heartbeat"),
    ],
)
async def test_source_refuses_invalid_helper_runtime_configuration_before_launch(
    ring_bytes: int,
    heartbeat_seconds: float,
    message: str,
) -> None:
    with pytest.raises(ValueError, match=message):
        await RealtimeProcessSource.launch(
            Path("/missing/helper"),
            ring_bytes=ring_bytes,
            heartbeat_seconds=heartbeat_seconds,
        )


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
