import asyncio
import math
import os
import socket
import stat
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Protocol

from aegisx_agent.realtime.protocol import (
    MAX_PACKET_BYTES,
    CredentialMessage,
    FatalMessage,
    HealthMessage,
    HelloMessage,
    HelperMessage,
    HelperMessageType,
    HelperProtocolError,
    LifecycleMessage,
    ShutdownAckMessage,
    decode_packet,
    encode_control_message,
)


class PacketTransport(Protocol):
    async def receive_packet(self) -> bytes: ...

    async def send_packet(self, packet: bytes) -> None: ...

    async def close(self) -> None: ...


class _HelperProcess(Protocol):
    def terminate(self) -> None: ...

    async def wait(self) -> int: ...


class SocketPacketTransport:
    def __init__(self, connection: socket.socket) -> None:
        socket_kind = connection.type & 0xF
        if connection.family != socket.AF_UNIX or socket_kind != socket.SOCK_SEQPACKET:
            raise ValueError("helper transport must be an AF_UNIX SOCK_SEQPACKET socket")
        connection.setblocking(False)
        self._connection = connection

    async def receive_packet(self) -> bytes:
        packet = await asyncio.get_running_loop().sock_recv(
            self._connection,
            MAX_PACKET_BYTES + 1,
        )
        if not packet:
            raise HelperProtocolError("helper disconnected")
        if len(packet) > MAX_PACKET_BYTES:
            raise HelperProtocolError("helper packet exceeds maximum size")
        return packet

    async def send_packet(self, packet: bytes) -> None:
        await asyncio.get_running_loop().sock_sendall(self._connection, packet)

    async def close(self) -> None:
        self._connection.close()


ProcessLauncher = Callable[[Path, int, int, float, bool, bool], Awaitable[_HelperProcess]]


async def _launch_process(
    helper_path: Path,
    socket_fd: int,
    ring_bytes: int,
    heartbeat_seconds: float,
    credentials: bool = False,
    provenance_requested: bool = False,
) -> _HelperProcess:
    environment = {
        "AEGISX_EBPF_HEARTBEAT_SECONDS": str(heartbeat_seconds),
        "AEGISX_EBPF_RING_BYTES": str(ring_bytes),
        "AEGISX_HELPER_FD": str(socket_fd),
    }
    if credentials:
        environment["AEGISX_EBPF_CREDENTIALS"] = "1"
    if provenance_requested:
        environment["AEGISX_EBPF_EXEC_PROVENANCE"] = "1"
    return await asyncio.create_subprocess_exec(
        str(helper_path),
        env=environment,
        pass_fds=(socket_fd,),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )


class RealtimeProcessSource:
    def __init__(
        self,
        transport: PacketTransport,
        process: _HelperProcess | None = None,
        *,
        credentials: bool = False,
        provenance_requested: bool = False,
    ) -> None:
        self._transport = transport
        self._shutdown_requested = False
        self._process = process
        self._hello: HelloMessage | None = None
        self._last_sequence = 0
        self._last_acknowledged = 0
        self._closed = False
        self._protocol_version = 3 if provenance_requested else (2 if credentials else 1)
        self._credentials_requested = credentials
        self._provenance_counts = {"available": 0, "unknown": 0}
        self._credential_state: str | None = None
        self._credential_count = 0
        self._last_credential_sequence = 0
        self._previous_credential_counters: tuple[int, int, int, int] | None = None

    @classmethod
    async def launch(
        cls,
        helper_path: Path,
        *,
        ring_bytes: int = 8 * 1024 * 1024,
        heartbeat_seconds: float = 5.0,
        launcher: ProcessLauncher = _launch_process,
        credentials: bool = False,
        provenance_requested: bool = False,
    ) -> "RealtimeProcessSource":
        if not helper_path.is_absolute():
            raise ValueError("helper path must be absolute")
        if not 1024 * 1024 <= ring_bytes <= 64 * 1024 * 1024 or ring_bytes & (ring_bytes - 1):
            raise ValueError("helper ring size must be a 1 MiB..64 MiB power of two")
        if not math.isfinite(heartbeat_seconds) or not 1 <= heartbeat_seconds <= 30:
            raise ValueError("helper heartbeat must be between 1 and 30 seconds")
        details = helper_path.lstat()
        if stat.S_ISLNK(details.st_mode) or not stat.S_ISREG(details.st_mode):
            raise ValueError("helper path must be a regular non-symlink file")
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            os.set_inheritable(child.fileno(), True)
            process = await launcher(
                helper_path,
                child.fileno(),
                ring_bytes,
                heartbeat_seconds,
                credentials,
                provenance_requested,
            )
        except Exception:
            parent.close()
            raise
        finally:
            child.close()
        source = cls(
            SocketPacketTransport(parent),
            process,
            credentials=credentials,
            provenance_requested=provenance_requested,
        )
        try:
            await source.start()
        except Exception:
            await source.close()
            raise
        return source

    @property
    def hello(self) -> HelloMessage:
        if self._hello is None:
            raise HelperProtocolError("helper source has not started")
        return self._hello

    async def start(self) -> HelloMessage:
        if self._hello is not None:
            raise HelperProtocolError("helper source was already started")
        try:
            message = decode_packet(
                await self._transport.receive_packet(), expected_version=self._protocol_version
            )
            if not isinstance(message, HelloMessage):
                raise HelperProtocolError("first helper message must be HELLO")
            if (message.credentials is not None) != self._credentials_requested:
                raise HelperProtocolError("HELLO credentials do not match requested features")
        except Exception:
            await self.close()
            raise
        self._hello = message
        self._credential_state = message.credentials.state if message.credentials else None
        return message

    async def receive(self) -> HelperMessage:
        hello = self._hello
        if hello is None:
            raise HelperProtocolError("helper source has not started")
        try:
            message = decode_packet(
                await self._transport.receive_packet(), expected_version=self._protocol_version
            )
            if isinstance(message, HelloMessage):
                raise HelperProtocolError("HELLO may only be the first helper message")
            if message.session_id != hello.session_id:
                raise HelperProtocolError("helper session id changed")
            if isinstance(message, (LifecycleMessage, CredentialMessage, HealthMessage)):
                if message.boot_id != hello.boot_id:
                    raise HelperProtocolError("helper boot id changed")
            expected = self._last_sequence + 1
            if message.sequence != expected:
                raise HelperProtocolError(
                    f"helper sequence was {message.sequence}, expected {expected}"
                )
            if self._protocol_version == 3:
                self._validate_provenance(message)
            if isinstance(message, CredentialMessage):
                if self._credential_state != "active":
                    raise HelperProtocolError("credential record outside active coverage")
                self._credential_count += 1
                self._last_credential_sequence = message.sequence
            if isinstance(message, HealthMessage) and message.credentials is not None:
                coverage = message.credentials
                if (
                    self._credential_state in {"failed", "unavailable"}
                    and coverage.state != self._credential_state
                ):
                    raise HelperProtocolError("credential coverage resumed without a new session")
                if self._credential_state == "active" and coverage.state == "unavailable":
                    raise HelperProtocolError("active credential coverage became a startup failure")
                if (
                    coverage.last_credential_sequence != self._last_credential_sequence
                    or coverage.consumed > self._credential_count
                ):
                    raise HelperProtocolError(
                        "credential health watermark/consumption is inconsistent"
                    )
                if coverage.state == "active" and coverage.consumed != self._credential_count:
                    raise HelperProtocolError("active credential consumption is incomplete")
                counters = (
                    coverage.produced,
                    coverage.consumed,
                    coverage.lost,
                    coverage.capture_errors,
                )
                previous = self._previous_credential_counters
                if previous is not None and any(
                    current < old for current, old in zip(counters, previous, strict=True)
                ):
                    raise HelperProtocolError("credential counters regressed")
                self._previous_credential_counters = counters
                self._credential_state = coverage.state
            self._last_sequence = message.sequence
            return message
        except Exception:
            await self.close()
            raise

    def _validate_provenance(self, message: HelperMessage) -> None:
        startup = self.hello.provenance
        if startup is None:
            raise HelperProtocolError("provenance session is missing startup status")
        if (
            isinstance(message, LifecycleMessage)
            and message.record.exec_file_provenance is not None
        ):
            state = message.record.exec_file_provenance.state
            if (startup.capture_mode == "legacy") != (state == "unavailable"):
                raise HelperProtocolError("exec provenance contradicts capture mode")
            if state in self._provenance_counts:
                self._provenance_counts[state] += 1
        if isinstance(message, HealthMessage):
            if (message.credentials is not None) != self._credentials_requested:
                raise HelperProtocolError("HEALTH credentials do not match requested features")
            coverage = message.provenance
            if (
                coverage is None
                or coverage.model_dump(exclude={"attempted", "available", "unknown"})
                != startup.model_dump()
            ):
                raise HelperProtocolError("provenance capture mode changed during session")
            if (coverage.available, coverage.unknown) != (
                self._provenance_counts["available"],
                self._provenance_counts["unknown"],
            ):
                raise HelperProtocolError("provenance counters do not match consumed exec evidence")

    async def acknowledge(self, sequence: int) -> None:
        hello = self._hello
        if hello is None or self._closed:
            raise HelperProtocolError("helper source is not active")
        if sequence <= self._last_acknowledged or sequence > self._last_sequence:
            raise HelperProtocolError("ACK sequence is not a new processed sequence")
        if not self._shutdown_requested:
            await self._transport.send_packet(
                encode_control_message(
                    HelperMessageType.ACK,
                    session_id=hello.session_id,
                    sequence=sequence,
                    version=self._protocol_version,
                )
            )
        self._last_acknowledged = sequence

    async def stop(self) -> None:
        await self._shutdown(None)

    async def stop_draining(self, on_message: Callable[[HelperMessage], Awaitable[None]]) -> None:
        """Commit in-flight packets before accepting the explicit shutdown ACK.

        The helper exits after sending its ACK. Consumer acknowledgements during
        this drain advance only the local durable watermark, never write to the
        closing peer. Normal live-session ACK-after-commit is unchanged.
        """
        await self._shutdown(on_message)

    async def _shutdown(
        self, on_message: Callable[[HelperMessage], Awaitable[None]] | None
    ) -> None:
        if self._closed:
            return
        if self._hello is None:
            await self.close()
            return
        try:
            await self._transport.send_packet(
                encode_control_message(
                    HelperMessageType.SHUTDOWN_REQUEST,
                    session_id=self._hello.session_id,
                    version=self._protocol_version,
                )
            )
            self._shutdown_requested = True
            # Bound the drain independently of the caller's existing time budget.
            for _ in range(10_001):
                response = await self.receive()
                if isinstance(response, ShutdownAckMessage):
                    break
                if on_message is None:
                    raise HelperProtocolError("helper did not acknowledge shutdown")
                await on_message(response)
            else:
                raise HelperProtocolError("helper shutdown drain exceeded its packet bound")
            if self._process is not None and await self._process.wait() != 0:
                raise HelperProtocolError("helper failed during shutdown")
        except asyncio.CancelledError:
            await self.close()
            raise
        except Exception:
            await self.close()
            raise
        self._closed = True
        await self._transport.close()

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        await self._transport.close()
        if self._process is not None:
            try:
                self._process.terminate()
            except ProcessLookupError:
                pass


__all__ = [
    "FatalMessage",
    "HealthMessage",
    "PacketTransport",
    "RealtimeProcessSource",
    "ShutdownAckMessage",
    "SocketPacketTransport",
]
