"""Bounded socket/helper preflight tests without launching native code."""
from pathlib import Path
from types import SimpleNamespace
import socket
import os
import json
from copy import deepcopy
import pytest
from aegisx_agent.realtime import source as module
from aegisx_agent.realtime.source import RealtimeProcessSource,SocketPacketTransport
from aegisx_agent.realtime.protocol import MAX_PACKET_BYTES,HelperProtocolError,HelperMessageType,encode_message


@pytest.mark.parametrize("ring", [0,1024*1024-1,1024*1024+1,64*1024*1024+1])
async def test_helper_ring_boundaries_fail_before_launch(tmp_path,ring):
    """Invalid ring bounds/non-power-of-two are rejected before native process launch."""
    with pytest.raises(ValueError):await RealtimeProcessSource.launch(tmp_path/"absent",ring_bytes=ring)


@pytest.mark.parametrize("heartbeat", [0,0.99,30.01,float("nan"),float("inf")])
async def test_helper_heartbeat_bounds_fail_before_launch(tmp_path,heartbeat):
    """Finite heartbeat within 1..30 seconds is required; invalid values never spawn a helper."""
    with pytest.raises(ValueError):await RealtimeProcessSource.launch(tmp_path/"absent",heartbeat_seconds=heartbeat)


async def test_relative_helper_path_is_rejected():
    """Helper path cannot be resolved through ambient working directory."""
    with pytest.raises(ValueError):await RealtimeProcessSource.launch(Path("relative"))


@pytest.mark.parametrize("kind", ["directory","symlink"])
async def test_helper_requires_regular_non_symlink(tmp_path,kind):
    """Nonregular/symlink helper path is rejected before descriptor inheritance or launch."""
    helper=tmp_path/"helper"
    if kind == "directory":helper.mkdir()
    else:
        other=tmp_path/"other";other.write_bytes(b"not-executed");helper.symlink_to(other)
    with pytest.raises(ValueError):await RealtimeProcessSource.launch(helper)


@pytest.mark.parametrize("family,kind", [(socket.AF_INET,socket.SOCK_STREAM),(socket.AF_UNIX,socket.SOCK_STREAM)])
def test_transport_rejects_wrong_socket_kind(family,kind):
    """Only AF_UNIX SOCK_SEQPACKET may carry framed helper evidence."""
    with socket.socket(family,kind) as connection:
        with pytest.raises(ValueError):SocketPacketTransport(connection)


@pytest.mark.parametrize("payload", [b"",b"x"*(MAX_PACKET_BYTES+1)])
async def test_transport_rejects_disconnect_or_oversized_packet(payload):
    """Empty/disconnected and oversized messages fail protocol validation rather than truncating evidence."""
    parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    transport=SocketPacketTransport(parent)
    try:
        child.send(payload)
        with pytest.raises(HelperProtocolError):await transport.receive_packet()
    finally:child.close();await transport.close()


async def test_failed_launcher_closes_both_socket_endpoints(tmp_path,monkeypatch):
    """Failed helper startup must not leak inherited or parent sockets."""
    helper=tmp_path/"helper";helper.write_bytes(b"not-executed")
    pair=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    async def fail(*a):raise OSError("synthetic launch failure")
    # Restore the global socket factory before pytest-asyncio creates its cleanup loop.
    with monkeypatch.context() as patch:
        patch.setattr(module.socket,"socketpair",lambda *a:pair)
        with pytest.raises(OSError):await RealtimeProcessSource.launch(helper,launcher=fail)
    assert all(connection.fileno() == -1 for connection in pair)


@pytest.mark.parametrize("credentials,provenance", [(False,False),(True,False),(False,True),(True,True)])
async def test_native_launcher_uses_minimal_explicit_environment(monkeypatch,credentials,provenance):
    """Host environment/secrets are not inherited; feature flags are independent and explicit."""
    captured={}
    async def spawn(*a,**kw):captured.update(kw);return SimpleNamespace()
    monkeypatch.setattr(module.asyncio,"create_subprocess_exec",spawn)
    await module._launch_process(Path("/synthetic/not-executed"),42,1024*1024,5,credentials,provenance)
    env=captured["env"]
    assert set(env) == {"AEGISX_EBPF_HEARTBEAT_SECONDS","AEGISX_EBPF_RING_BYTES","AEGISX_HELPER_FD"} | ({"AEGISX_EBPF_CREDENTIALS"} if credentials else set()) | ({"AEGISX_EBPF_EXEC_PROVENANCE"} if provenance else set())
    assert captured["pass_fds"] == (42,)


def vector(version,name,**changes):
    root=Path(module.__file__).resolve().parents[5]
    vectors=json.loads((root/f"components/ebpf-helper/protocol/golden-v{version}.json").read_text())["vectors"]
    item=next(v for v in vectors if v["name"] == name)
    payload=deepcopy(item["payload"]);payload.update(changes)
    return encode_message(HelperMessageType(item["message_type"]),payload,version=version)


class Packets:
    def __init__(self,items):self.items=list(items);self.closed=False;self.sent=[]
    async def receive_packet(self):return self.items.pop(0)
    async def send_packet(self,data):self.sent.append(data)
    async def close(self):self.closed=True


async def test_socket_roundtrip_preserves_exact_packet_boundaries():
    """Bounded Unix packet transport sends and receives exact bytes without truncation."""
    parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    transport=SocketPacketTransport(parent)
    try:
        await transport.send_packet(b"request");assert child.recv(128) == b"request"
        child.send(b"response");assert await transport.receive_packet() == b"response"
    finally:child.close();await transport.close()


@pytest.mark.parametrize("valid_hello", [True,False])
async def test_launch_handshake_owns_and_cleans_socket_lifecycle(tmp_path,valid_hello):
    """An injected in-process helper handshake succeeds only with valid HELLO; failures close resources."""
    helper=tmp_path/"helper";helper.write_bytes(b"not-executed")
    opened=[]
    class Process:
        def terminate(self):
            for connection in opened:connection.close()
        async def wait(self):return 0
    async def launcher(path,fd,*args):
        connection=socket.socket(fileno=os.dup(fd));opened.append(connection)
        connection.send(vector(1,"hello") if valid_hello else b"bad")
        return Process()
    try:
        if valid_hello:
            source=await RealtimeProcessSource.launch(helper,launcher=launcher)
            assert source.hello.protocol_version == 1
            await source.close();await source.close()
        else:
            with pytest.raises(HelperProtocolError):await RealtimeProcessSource.launch(helper,launcher=launcher)
    finally:
        for connection in opened:connection.close()


async def test_source_lifecycle_rejects_unstarted_and_repeated_controls():
    """HELLO is required once; ACK requires a new processed sequence; repeated HELLO closes the session."""
    source=RealtimeProcessSource(Packets([vector(1,"hello"),vector(1,"hello")]))
    with pytest.raises(HelperProtocolError):_ = source.hello
    with pytest.raises(HelperProtocolError):await source.receive()
    with pytest.raises(HelperProtocolError):await source.acknowledge(1)
    await source.start()
    with pytest.raises(HelperProtocolError):await source.start()
    with pytest.raises(HelperProtocolError):await source.acknowledge(1)
    with pytest.raises(HelperProtocolError):await source.receive()


async def test_nonhello_first_packet_is_rejected():
    """A lifecycle record cannot establish a trusted helper session without HELLO."""
    transport=Packets([vector(1,"fork")]);source=RealtimeProcessSource(transport)
    with pytest.raises(HelperProtocolError):await source.start()
    assert transport.closed


async def test_stop_before_start_is_safe_and_process_exit_race_is_ignored():
    """Stopping an unstarted source closes transport; already-exited helper is not an error."""
    class Gone:
        def terminate(self):raise ProcessLookupError()
    transport=Packets([]);source=RealtimeProcessSource(transport,Gone())
    await source.stop();await source.close()
    assert transport.closed


@pytest.mark.parametrize("scenario", ["wrong-ack","failed-exit"])
async def test_shutdown_requires_ack_and_successful_process_exit(scenario):
    """A wrong shutdown response or nonzero helper exit must close the source and report protocol failure."""
    class Process:
        def terminate(self):pass
        async def wait(self):return 1
    packet=vector(1,"fork") if scenario == "wrong-ack" else vector(1,"shutdown_ack",sequence=1)
    transport=Packets([vector(1,"hello"),packet]);source=RealtimeProcessSource(transport,Process())
    await source.start()
    with pytest.raises(HelperProtocolError):await source.stop()
    assert transport.closed


@pytest.mark.parametrize("scenario", ["resume-unavailable","active-to-unavailable","counter-regression"])
async def test_credential_coverage_cannot_resume_or_regress_in_session(scenario):
    """Credential health transitions require a new session after failure/unavailability and monotonic counters."""
    health={"state":"active","reason":None,"produced":0,"consumed":0,"lost":0,"capture_errors":0,"last_credential_sequence":0,"ring_size":1048576}
    hello="hello_credentials_unavailable" if scenario == "resume-unavailable" else "hello_credentials_active"
    packets=[vector(2,hello)]
    if scenario == "counter-regression":
        packets.append(vector(2,"health_components_separate",sequence=1,credentials={**health,"produced":2}))
        packets.append(vector(2,"health_components_separate",sequence=2,credentials={**health,"produced":1}))
    else:
        if scenario == "active-to-unavailable":health.update(state="unavailable",reason="unsupported")
        packets.append(vector(2,"health_components_separate",sequence=1,credentials=health))
    transport=Packets(packets);source=RealtimeProcessSource(transport,credentials=True)
    await source.start()
    if scenario == "counter-regression":await source.receive()
    with pytest.raises(HelperProtocolError):await source.receive()
    assert transport.closed
