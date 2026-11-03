"""Opt-in harmless owned-VM pipeline proof; no daily-host execution or installer claim."""

import asyncio
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from aegisx_agent.outbox import AsyncLocalTelemetryStore
from aegisx_agent.realtime.normalization import ClockAnchor, normalize_kernel_record
from aegisx_agent.realtime.protocol import CredentialMessage, HealthMessage, LifecycleMessage
from aegisx_agent.realtime.source import RealtimeProcessSource

ROOT = Path(__file__).parents[4]


def script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f"scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.asyncio
@pytest.mark.skipif(
    not os.getenv("AEGISX_NATIVE_PROVENANCE_VM_ID"),
    reason="requires authorized disposable provenance VM and isolated backend",
)
async def test_native_exec_context_is_durable_and_delivered_exactly(tmp_path):
    validator = script("validate-exec-provenance-safely")
    proof = script("test-provenance-support")
    machine_id = os.environ["AEGISX_NATIVE_PROVENANCE_VM_ID"]
    validator.authorize(machine_id)
    budget = int(os.environ["AEGISX_NATIVE_PROVENANCE_BUDGET"])
    validator.check_budget(budget)
    assert budget >= 12
    helper = Path(os.environ["AEGISX_NATIVE_PROVENANCE_HELPER"])
    proof.validate_helper(helper)
    credentials = os.environ["AEGISX_NATIVE_PROVENANCE_CREDENTIALS"] == "1"
    api_url = os.environ["AEGISX_NATIVE_PROVENANCE_API_URL"]
    assert api_url in {"http://10.0.2.2:58039", "http://127.0.0.1:58039"}
    output = Path(os.environ["AEGISX_NATIVE_PROVENANCE_REPORT"])
    validator.check_output(output)
    external_id = "disposable-provenance-" + uuid4().hex
    anchor = ClockAnchor(time.clock_gettime_ns(time.CLOCK_BOOTTIME), datetime.now(UTC))
    true = Path("/usr/bin/true")
    shell = Path("/usr/bin/sh").resolve()
    shebang = tmp_path / "harmless-script"
    shebang.write_text("#!/usr/bin/true\n")
    shebang.chmod(0o700)
    linked = tmp_path / "harmless-elf"
    shutil.copyfile(true, linked)
    linked.chmod(0o700)
    hardlink = tmp_path / "hardlink"
    hardlink.hardlink_to(linked)
    symlink = tmp_path / "symlink"
    symlink.symlink_to(linked)
    unlinked = tmp_path / "unlinked-elf"
    shutil.copyfile(true, unlinked)
    unlinked.chmod(0o700)
    descriptors = []

    def held(path):
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        descriptors.append(descriptor)
        return descriptor

    true_fd, shell_fd, link_fd, unlink_fd, python_fd = map(
        held, [true, shell, linked, unlinked, Path(sys.executable)]
    )
    unlinked.unlink()
    true_context = proof.context_for_fd(true_fd)
    shell_context = proof.context_for_fd(shell_fd)
    linked_context = proof.context_for_fd(link_fd)
    unlinked_context = proof.context_for_fd(unlink_fd)
    python_context = proof.context_for_fd(python_fd)
    assert unlinked_context["link_count"] == 0
    oracles = {}
    for name, descriptor, context in (
        ("true", true_fd, true_context),
        ("shell", shell_fd, shell_context),
        ("linked", link_fd, linked_context),
        ("unlinked", unlink_fd, unlinked_context),
        ("python", python_fd, python_context),
    ):
        info = os.fstat(descriptor)
        oracles[name] = {
            "kernel_context": context,
            "userspace_device": [os.major(info.st_dev), os.minor(info.st_dev)],
            "userspace_inode": info.st_ino,
        }
    fixtures = {}
    processes = []

    async def run_case(name, argv, expected, pass_fds=(), returncode=0):
        process = await asyncio.create_subprocess_exec(
            *map(str, argv),
            env={},
            pass_fds=pass_fds,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        processes.append(process)
        fixtures[name] = (process.pid, expected)
        assert await asyncio.wait_for(process.wait(), 3) == returncode

    async def workload():
        await run_case("elf", [true], [(str(true), true_context)])
        await run_case("fast_exit", [true], [(str(true), true_context)])
        await run_case(
            "repeated_exec",
            [shell, "-c", "exec /usr/bin/true"],
            [(str(shell), shell_context), (str(true), true_context)],
        )
        await run_case(
            "fd_path",
            [f"/proc/self/fd/{true_fd}"],
            [(f"/proc/self/fd/{true_fd}", true_context)],
            (true_fd,),
        )
        await run_case(
            "unlinked_fd_path",
            [f"/proc/self/fd/{unlink_fd}"],
            [(f"/proc/self/fd/{unlink_fd}", unlinked_context)],
            (unlink_fd,),
        )
        assert os.execve in os.supports_fd
        for name, descriptor, context in (
            ("fd_execveat", true_fd, true_context),
            ("unlinked_fd_execveat", unlink_fd, unlinked_context),
        ):
            await run_case(
                name,
                [sys.executable, "-c", f"import os; os.execve({descriptor}, ['true'], {{}})"],
                [(sys.executable, python_context), (f"/dev/fd/{descriptor}", context)],
                (descriptor,),
            )
        await run_case("shebang", [shebang], [(str(shebang), true_context)])
        await run_case("explicit_interpreter", [shell, shebang], [(str(shell), shell_context)])
        await run_case("symlink", [symlink], [(str(symlink), linked_context)])
        await run_case("hardlink", [hardlink], [(str(hardlink), linked_context)])
        # The successful shell exec is expected. Its subsequent ENOENT attempt
        # must not create a second successful EXEC for this same PID.
        await run_case(
            "failed_exec",
            [shell, "-c", f"exec {tmp_path / 'missing'}"],
            [(str(shell), shell_context)],
            returncode=127,
        )

    path = tmp_path / "native.sqlite3"
    store = await AsyncLocalTelemetryStore.open(path, max_events=10000)
    source = await RealtimeProcessSource.launch(
        helper, heartbeat_seconds=1, credentials=credentials, provenance_requested=True
    )
    captured = []
    latencies = []
    task = None
    health_after_done = 0
    lost = 0
    try:
        assert source.hello.protocol_version == 3
        assert source.hello.provenance.state == "active"
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            message = await asyncio.wait_for(source.receive(), 4)
            if isinstance(message, LifecycleMessage):
                event = normalize_kernel_record(external_id, message.record, anchor)
                await store.enqueue_batch([event])
                # The real journal is independently readable before ACK.
                assert any(row.id == event.id for row in await store.peek(10000))
                if event.event_type == "process.exec_observed":
                    captured.append(event)
                    latencies.append(
                        (
                            time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                            - message.record.event_boottime_ns
                        )
                        / 1_000_000
                    )
            elif isinstance(message, HealthMessage):
                assert message.provenance.state == "active"
                assert message.provenance.attempted == (
                    message.provenance.available + message.provenance.unknown
                )
                assert proof.dropped_capabilities(source._process.pid)
                lost = message.lost
                assert lost == 0
                if credentials:
                    assert message.credentials.state == "active"
                    assert message.credentials.capture_errors == message.credentials.lost == 0
                else:
                    assert message.credentials is None
                if task is None:
                    task = asyncio.create_task(workload())
                elif task.done():
                    await task
                    health_after_done += 1
            elif isinstance(message, CredentialMessage):
                assert credentials
                # This fixture never changes credentials. Unexpected task evidence
                # is not silently discarded or counted as lifecycle acceptance.
                raise AssertionError("unexpected credential transition in harmless workload")
            else:
                raise AssertionError("unexpected native helper message")
            await source.acknowledge(message.sequence)
            if health_after_done >= 2:
                break
        assert health_after_done >= 2
        await source.stop()
    finally:
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        for process in processes:
            if process.returncode is None:
                process.kill()
                await process.wait()
        await source.close()
        await store.close()
        for descriptor in descriptors:
            os.close(descriptor)

    case_results = {}
    selected = []
    for name, (pid, expected) in fixtures.items():
        actual = [event for event in captured if event.data["pid"] == pid]
        assert len(actual) == len(expected), name
        assert len({event.id for event in actual}) == len(expected)
        for event, (filename, context) in zip(actual, expected, strict=True):
            assert event.data["executable"] == filename, name
            proof.validate_context(event.data["exec_file_provenance"], context)
            selected.append(event)
        case_results[name] = True

    reopened = await AsyncLocalTelemetryStore.open(path, max_events=10000)
    try:
        queued = await reopened.peek(10000)
        persisted = {event.id: event for event in queued}
        assert all(persisted[event.id] == event for event in selected)
        before = await reopened.count()
        await reopened.enqueue_batch(selected)
        assert await reopened.count() == before
        async with httpx.AsyncClient(timeout=0.5, trust_env=False) as offline:
            with pytest.raises(httpx.TransportError):
                await offline.post("http://127.0.0.1:1/api/v1/telemetry/events", json={})
        assert await reopened.count() == before
        async with httpx.AsyncClient(base_url=api_url, timeout=10, trust_env=False) as client:
            response = await client.post(
                "/api/v1/devices/register",
                json={
                    "external_id": external_id,
                    "name": "Owned provenance VM acceptance",
                    "os": "Linux",
                    "os_version": "disposable",
                    "kernel": os.uname().release,
                    "architecture": os.uname().machine,
                },
            )
            assert response.status_code == 201
            backend_device = response.json()["device"]["id"]
            headers = {"Authorization": "Bearer " + response.json()["token"]}
            for start in range(0, len(queued), 100):
                batch = queued[start : start + 100]
                body = {"events": [event.model_dump(mode="json") for event in batch]}
                response = await client.post("/api/v1/telemetry/events", headers=headers, json=body)
                assert response.status_code == 202, response.text
                assert response.json() == {"accepted": len(batch), "duplicates": 0}
                await reopened.acknowledge([event.id for event in batch])
                response = await client.post("/api/v1/telemetry/events", headers=headers, json=body)
                assert response.json() == {"accepted": 0, "duplicates": len(batch)}
        assert await reopened.count() == 0
        report = {
            "machine_id": machine_id,
            "run_id": os.environ["AEGISX_NATIVE_PROVENANCE_RUN_ID"],
            "helper_sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
            "generated_at_ns": time.time_ns(),
            "native_capture": True,
            "protocol_version": 3,
            "provenance_state": "active",
            "credentials_requested": credentials,
            "lost": lost,
            "journal_reopen_exact": True,
            "local_replay_idempotent": True,
            "offline_refusal_preserved": True,
            "backend_replay_idempotent": True,
            "pending_after_delivery": 0,
            "case_results": case_results,
            "preexec_oracles": oracles,
            "expected_fixture_context": {
                name: expected for name, (_, expected) in fixtures.items()
            },
            "backend_device_id": backend_device,
            "backend_accepted_events": len(queued),
            "fixture_events": [event.model_dump(mode="json") for event in selected],
            "capture_latency_ms": latencies,
            "remaining_gates": [
                "actual_pid_reuse",
                "native_faults",
                "pressure_overhead",
                "cli_sudo_pam",
            ],
        }
        descriptor = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            json.dump(report, stream, indent=2)
    finally:
        await reopened.close()
