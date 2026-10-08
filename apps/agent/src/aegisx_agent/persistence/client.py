import asyncio
import hashlib
import os
import socket
import stat
import struct
from pathlib import Path
from uuid import UUID

from aegisx_agent.persistence.protocol import PersistenceProtocolError, decode_snapshot
from aegisx_agent.persistence.types import ScopeSnapshot

ROOT_HELPER_UID = 0
REQUEST_TIMEOUT_SECONDS = 8.0
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
DEFAULT_SOCKET_PATH = Path("/run/aegisx-persistence/collector.sock")
_REQUEST = b'{"protocol_version":1,"operation":"snapshot"}'


def _validate_endpoint(path: Path) -> None:
    try:
        if not path.is_absolute() or len(os.fsencode(path)) >= 108:
            raise ValueError
        for parent in reversed(path.parents):
            details = parent.lstat()
            if not stat.S_ISDIR(details.st_mode) or details.st_uid != 0 or details.st_mode & 0o022:
                raise ValueError
        details = path.lstat()
        if (
            not stat.S_ISSOCK(details.st_mode)
            or details.st_uid not in {0, os.getuid()}
            or details.st_mode & 0o077
        ):
            raise ValueError
    except (OSError, ValueError):
        raise PersistenceClientError("UNSAFE_ENDPOINT") from None


class PersistenceClientError(RuntimeError):
    """A bounded transport operation failed without exposing raw responses."""


class PersistenceClient:
    def __init__(self, socket_path: Path = DEFAULT_SOCKET_PATH) -> None:
        self._socket_path = socket_path
        self._lock = asyncio.Lock()
        self._last_scan: tuple[UUID, bytes] | None = None

    async def snapshot(self) -> tuple[ScopeSnapshot, ...]:
        try:
            async with asyncio.timeout(REQUEST_TIMEOUT_SECONDS), self._lock:
                _validate_endpoint(self._socket_path)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                    connection.setblocking(False)
                    loop = asyncio.get_running_loop()
                    await loop.sock_connect(connection, str(self._socket_path))
                    _, uid, _ = struct.unpack(
                        "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                    )
                    if uid != ROOT_HELPER_UID:
                        raise PersistenceClientError("UNTRUSTED_PEER")
                    await loop.sock_sendall(connection, struct.pack("!I", len(_REQUEST)) + _REQUEST)
                    header = await self._read_exactly(connection, 4)
                    length = struct.unpack("!I", header)[0]
                    if not 0 < length <= MAX_RESPONSE_BYTES:
                        raise PersistenceClientError("INVALID_FRAME")
                    payload = await self._read_exactly(connection, length)
                try:
                    scopes = await asyncio.to_thread(decode_snapshot, payload)
                except PersistenceProtocolError:
                    raise PersistenceClientError("INVALID_RESPONSE") from None
                digest = hashlib.sha256(payload).digest()
                scan_id = scopes[0].scan_id
                if self._last_scan is not None:
                    previous_id, previous_digest = self._last_scan
                    if previous_id == scan_id and previous_digest != digest:
                        raise PersistenceClientError("CONFLICTING_SCAN")
                self._last_scan = (scan_id, digest)
                return scopes
        except TimeoutError:
            raise PersistenceClientError("TIMEOUT") from None
        except OSError:
            raise PersistenceClientError("UNAVAILABLE") from None

    @staticmethod
    async def _read_exactly(connection: socket.socket, size: int) -> bytes:
        loop = asyncio.get_running_loop()
        payload = bytearray()
        while len(payload) < size:
            chunk = await loop.sock_recv(connection, min(size - len(payload), 65536))
            if not chunk:
                raise PersistenceClientError("INVALID_FRAME")
            payload.extend(chunk)
        return bytes(payload)
