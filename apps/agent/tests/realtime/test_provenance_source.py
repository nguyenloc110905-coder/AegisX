import pytest

from aegisx_agent.realtime.protocol import HelperMessageType, HelperProtocolError, encode_message
from aegisx_agent.realtime.source import RealtimeProcessSource

from .test_provenance_protocol import legacy, v3
from .test_source import FakeTransport


def packet(kind: HelperMessageType, payload: dict) -> bytes:
    return encode_message(kind, payload, version=3)


def stream(*messages: tuple[HelperMessageType, dict], unavailable: bool = False) -> FakeTransport:
    hello = v3("hello")
    if unavailable:
        hello["provenance"] = {
            "requested": True,
            "state": "unavailable",
            "capture_mode": "legacy",
            "reason": "unsupported",
        }
    return FakeTransport(
        [
            packet(HelperMessageType.HELLO, hello),
            *(packet(kind, payload) for kind, payload in messages),
        ]
    )


@pytest.mark.asyncio
async def test_source_accepts_v3_exec_health_and_acks_same_global_sequence() -> None:
    event = {**v3("exec"), "sequence": 1}
    health = {
        **v3("health"),
        "sequence": 2,
        "last_lifecycle_sequence": 1,
        "consumed": 1,
        "produced": 1,
    }
    transport = stream((HelperMessageType.PROCESS_EXEC, event), (HelperMessageType.HEALTH, health))
    source = RealtimeProcessSource(transport, provenance_requested=True)
    await source.start()
    assert (await source.receive()).record.exec_file_provenance.state == "available"
    assert (await source.receive()).provenance.attempted == 1
    await source.acknowledge(2)
    assert transport.sent[0][:8] == b"AGXR\x00\x03\x00\x64"


@pytest.mark.asyncio
@pytest.mark.parametrize("credentials", [False, True])
async def test_source_requires_hello_to_match_requested_credentials(credentials: bool) -> None:
    hello = v3("hello", not credentials)
    transport = FakeTransport([packet(HelperMessageType.HELLO, hello)])
    source = RealtimeProcessSource(transport, provenance_requested=True, credentials=credentials)
    with pytest.raises(HelperProtocolError, match="credentials"):
        await source.start()
    assert transport.closed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad", ["counters", "missing_credentials", "changed_mode", "underreported"]
)
async def test_source_rejects_inconsistent_provenance_coverage(bad: str) -> None:
    event = {**v3("exec"), "sequence": 1}
    health = {**v3("health"), "sequence": 2, "last_lifecycle_sequence": 1}
    if bad == "counters":
        health["provenance"].update(attempted=2, available=2)
    elif bad == "underreported":
        health["provenance"].update(attempted=0, available=0)
    elif bad == "changed_mode":
        health["provenance"] = {
            "requested": True,
            "state": "unavailable",
            "capture_mode": "legacy",
            "reason": "unsupported",
            "attempted": 0,
            "available": 0,
            "unknown": 0,
        }
    else:
        health["credentials"] = legacy("health_components_separate", 2)["credentials"]
    transport = stream((HelperMessageType.PROCESS_EXEC, event), (HelperMessageType.HEALTH, health))
    source = RealtimeProcessSource(transport, provenance_requested=True)
    await source.start()
    await source.receive()
    with pytest.raises(HelperProtocolError):
        await source.receive()
    assert transport.closed


@pytest.mark.asyncio
async def test_source_fallback_requires_unavailable_exec_not_invented_success() -> None:
    transport = stream(
        (HelperMessageType.PROCESS_EXEC, {**v3("exec"), "sequence": 1}), unavailable=True
    )
    source = RealtimeProcessSource(transport, provenance_requested=True)
    await source.start()
    with pytest.raises(HelperProtocolError, match="provenance"):
        await source.receive()
    assert transport.closed


@pytest.mark.asyncio
async def test_source_unknown_reads_count_as_unknown_not_loss() -> None:
    event = {**v3("exec"), "sequence": 1}
    event["exec_file_provenance"] = {
        "version": 2,
        "state": "unknown",
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
        "identity_scope": "kernel_inode_superblock",
        "reason": "read_failure",
    }
    health = {**v3("health"), "sequence": 2, "last_lifecycle_sequence": 1}
    health["provenance"].update(available=0, unknown=1)
    transport = stream((HelperMessageType.PROCESS_EXEC, event), (HelperMessageType.HEALTH, health))
    source = RealtimeProcessSource(transport, provenance_requested=True)
    await source.start()
    await source.receive()
    assert (await source.receive()).provenance.unknown == 1


@pytest.mark.asyncio
async def test_v3_mixed_credentials_exec_health_share_one_sequence_and_cumulative_ack() -> None:
    hello = v3("hello", True)
    cred = {**legacy("credential_nonleader", 2), "sequence": 1}
    event = {**v3("exec"), "sequence": 2}
    health = {
        **v3("health", True),
        "sequence": 3,
        "last_lifecycle_sequence": 2,
        "consumed": 1,
        "produced": 1,
    }
    health["credentials"]["last_credential_sequence"] = 1
    transport = FakeTransport(
        [
            packet(HelperMessageType.HELLO, hello),
            packet(HelperMessageType.CREDENTIAL_CHANGE, cred),
            packet(HelperMessageType.PROCESS_EXEC, event),
            packet(HelperMessageType.HEALTH, health),
        ]
    )
    source = RealtimeProcessSource(transport, credentials=True, provenance_requested=True)
    await source.start()
    assert [(await source.receive()).sequence for _ in range(3)] == [1, 2, 3]
    await source.acknowledge(3)
    assert transport.sent[0][12:].startswith(b'{"sequence":3,')


@pytest.mark.asyncio
async def test_v3_health_cannot_regress_metadata_counters() -> None:
    first = {**v3("health"), "sequence": 2, "last_lifecycle_sequence": 1}
    second = {**v3("health"), "sequence": 3, "last_lifecycle_sequence": 1}
    second["provenance"].update(attempted=0, available=0)
    transport = stream(
        (HelperMessageType.PROCESS_EXEC, {**v3("exec"), "sequence": 1}),
        (HelperMessageType.HEALTH, first),
        (HelperMessageType.HEALTH, second),
    )
    source = RealtimeProcessSource(transport, provenance_requested=True)
    await source.start()
    await source.receive()
    await source.receive()
    with pytest.raises(HelperProtocolError, match="counters"):
        await source.receive()
    assert transport.closed


@pytest.mark.asyncio
async def test_v3_fallback_exec_and_zero_metadata_counters_are_honest() -> None:
    event = {**v3("exec"), "sequence": 1}
    event["exec_file_provenance"] = {
        "version": 2,
        "state": "unavailable",
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
        "identity_scope": "kernel_inode_superblock",
        "reason": "feature_unavailable",
    }
    health = {**v3("health"), "sequence": 2, "last_lifecycle_sequence": 1}
    health["provenance"].update(
        state="unavailable", capture_mode="legacy", reason="unsupported", attempted=0, available=0
    )
    transport = stream(
        (HelperMessageType.PROCESS_EXEC, event),
        (HelperMessageType.HEALTH, health),
        unavailable=True,
    )
    source = RealtimeProcessSource(transport, provenance_requested=True)
    await source.start()
    assert (await source.receive()).record.exec_file_provenance.state == "unavailable"
    assert (await source.receive()).provenance.attempted == 0
