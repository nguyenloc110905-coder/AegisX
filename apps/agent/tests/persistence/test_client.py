import asyncio
import json
import os
import struct
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from test_protocol import response as valid_response

from aegisx_agent.persistence.client import PersistenceClient, PersistenceClientError


class ObservedRequests(list[bytes]):
    def __init__(self) -> None:
        super().__init__()
        self.ready = asyncio.Event()


@asynccontextmanager
async def server(
    path: Path, response: bytes, *, hold: bool = False, bytewise: bool = False
) -> AsyncIterator[ObservedRequests]:
    requests = ObservedRequests()
    active: set[asyncio.Task[None]] = set()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        active.add(task)
        try:
            size = struct.unpack("!I", await reader.readexactly(4))[0]
            requests.append(await reader.readexactly(size))
            requests.ready.set()
            if hold:
                await reader.read()
            else:
                chunks = (bytes([item]) for item in response) if bytewise else (response,)
                for chunk in chunks:
                    writer.write(chunk)
                    await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()
            active.remove(task)

    listener = await asyncio.start_unix_server(handle, path=path)
    try:
        yield requests
    finally:
        listener.close()
        await listener.wait_closed()
        for task in tuple(active):
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)


def framed(payload: dict[str, Any]) -> bytes:
    encoded = json.dumps(payload).encode()
    return struct.pack("!I", len(encoded)) + encoded


@pytest.fixture
def fixture_endpoint() -> Any:
    # Only transport success tests replace root ownership/UID trust. Separate
    # tests below exercise real kernel credentials and filesystem rejection.
    with (
        patch("aegisx_agent.persistence.client._validate_endpoint"),
        patch("aegisx_agent.persistence.client.ROOT_HELPER_UID", os.getuid()),
    ):
        yield


@pytest.mark.asyncio
async def test_snapshot_uses_only_fixed_protocol_request(
    tmp_path: Path, fixture_endpoint: Any
) -> None:
    path = tmp_path / "collector.sock"
    async with server(path, framed(valid_response()), bytewise=True) as requests:
        scopes = await PersistenceClient(path).snapshot()
    assert len(scopes) == 3
    assert json.loads(requests[0]) == {"protocol_version": 1, "operation": "snapshot"}


@pytest.mark.asyncio
async def test_real_unprivileged_peer_is_not_a_root_helper(tmp_path: Path) -> None:
    if os.getuid() == 0:
        pytest.skip("requires an unprivileged test runner")
    path = tmp_path / "collector.sock"
    async with server(path, framed(valid_response())) as requests:
        with patch("aegisx_agent.persistence.client._validate_endpoint"):
            with pytest.raises(PersistenceClientError, match="UNTRUSTED_PEER"):
                await PersistenceClient(path).snapshot()
    assert requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize("raw", [b"\0\0", struct.pack("!I", 8) + b"{}", struct.pack("!I", 0)])
async def test_partial_or_empty_frame_fails_safely(
    tmp_path: Path, fixture_endpoint: Any, raw: bytes
) -> None:
    async with server(tmp_path / "collector.sock", raw):
        with pytest.raises(PersistenceClientError, match="INVALID_FRAME"):
            await PersistenceClient(tmp_path / "collector.sock").snapshot()


@pytest.mark.asyncio
async def test_oversized_frame_rejected_before_body_read(
    tmp_path: Path, fixture_endpoint: Any
) -> None:
    async with server(tmp_path / "collector.sock", struct.pack("!I", 4 * 1024 * 1024 + 1)):
        with pytest.raises(PersistenceClientError, match="INVALID_FRAME"):
            await PersistenceClient(tmp_path / "collector.sock").snapshot()


@pytest.mark.asyncio
async def test_wrong_snapshot_version_fails_without_raw_payload(
    tmp_path: Path, fixture_endpoint: Any
) -> None:
    payload = valid_response()
    payload["protocol_version"] = 2
    payload["private_token"] = "do-not-log-this"
    async with server(tmp_path / "collector.sock", framed(payload)):
        with pytest.raises(PersistenceClientError, match="INVALID_RESPONSE") as caught:
            await PersistenceClient(tmp_path / "collector.sock").snapshot()
    assert "do-not-log-this" not in str(caught.value)


@pytest.mark.asyncio
async def test_timeout_and_cancellation_close_connection(
    tmp_path: Path, fixture_endpoint: Any
) -> None:
    path = tmp_path / "collector.sock"
    async with server(path, b"", hold=True):
        with patch("aegisx_agent.persistence.client.REQUEST_TIMEOUT_SECONDS", 0.02):
            with pytest.raises(PersistenceClientError, match="TIMEOUT"):
                await PersistenceClient(path).snapshot()
        client = PersistenceClient(path)
        task = asyncio.create_task(client.snapshot())
        await asyncio.sleep(0.02)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


@pytest.mark.asyncio
async def test_missing_endpoint_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(PersistenceClientError, match="UNSAFE_ENDPOINT"):
        await PersistenceClient(tmp_path / "missing.sock").snapshot()


@pytest.mark.asyncio
async def test_user_owned_socket_tree_is_not_a_trusted_endpoint(tmp_path: Path) -> None:
    if os.getuid() == 0:
        pytest.skip("requires an unprivileged test runner")
    path = tmp_path / "collector.sock"
    async with server(path, framed(valid_response())):
        with pytest.raises(PersistenceClientError, match="UNSAFE_ENDPOINT"):
            await PersistenceClient(path).snapshot()


@pytest.mark.asyncio
async def test_same_scan_replay_must_not_change_payload(
    tmp_path: Path, fixture_endpoint: Any
) -> None:
    path = tmp_path / "collector.sock"
    payload = valid_response()
    client = PersistenceClient(path)
    async with server(path, framed(payload)):
        await client.snapshot()
        await client.snapshot()  # exact replay is safe for downstream idempotency
    path.unlink()
    payload["scopes"][0]["ended_at"] = "2026-10-09T01:00:02+00:00"
    async with server(path, framed(payload)):
        with pytest.raises(PersistenceClientError, match="CONFLICTING_SCAN"):
            await client.snapshot()


@pytest.mark.asyncio
async def test_cancelled_single_flight_releases_lock(tmp_path: Path, fixture_endpoint: Any) -> None:
    path = tmp_path / "collector.sock"
    client = PersistenceClient(path)
    async with server(path, b"", hold=True) as requests:
        first = asyncio.create_task(client.snapshot())
        second = asyncio.create_task(client.snapshot())
        try:
            await asyncio.wait_for(requests.ready.wait(), timeout=1)
            await asyncio.sleep(0)
            assert len(requests) == 1
        finally:
            first.cancel()
            second.cancel()
            await asyncio.gather(first, second, return_exceptions=True)
    path.unlink()
    async with server(path, framed(valid_response())):
        assert len(await client.snapshot()) == 3
