"""Bounded harmless host scenarios; requires the user's running AegisX stack.

Run with: uv run --project apps/api python scripts/validate-realtime-safely.py
Only owned temporary files/processes and 127.0.0.1 sockets are touched. Database
and journal inspection is read-only. This is capture validation, not a malware benchmark.
"""

import asyncio
import hashlib
import json
import os
import selectors
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from aegisx_api.config import Settings
from aegisx_api.models.correlation import CorrelationCandidate, correlation_candidate_events
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.operator.runtime import runtime_summary
from aegisx_api.operator.settings import LocalAgentSettings
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


def save_report(path: Path, payload: dict) -> None:
    with open(path, "x", opener=lambda target, flags: os.open(target, flags, 0o600)) as stream:
        json.dump(payload, stream, indent=2)


def equivalent_data(local: dict, persisted: dict) -> bool:
    if local.keys() != persisted.keys():
        return False
    for key, value in local.items():
        if key in {"started_at", "executed_at"} and isinstance(value, str):
            try:
                if datetime.fromisoformat(value) != datetime.fromisoformat(persisted[key]):
                    return False
            except (ValueError, TypeError):
                return False
        elif value != persisted[key]:
            return False
    return True


async def main() -> int:
    if os.geteuid() == 0:
        raise RuntimeError("Run as your regular user, never as root")
    state = LocalAgentSettings().state_directory.expanduser()
    runtime = state / "agent-runtime.json"
    if "Enhanced realtime healthy" not in runtime_summary(runtime):
        raise RuntimeError("Start aegisx run and wait for Enhanced realtime healthy first")
    external_id = json.loads((state / "identity.json").read_text())["external_id"]
    engine = create_async_engine(Settings().database_url)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    started = datetime.now(UTC)
    processes: list[subprocess.Popen] = []
    cases: dict[str, list[int]] = {}
    outputs: dict[str, str] = {}
    thread_ids: list[int] = []
    report: dict = {"started_at": started.isoformat(), "capture_cases": {}}

    def spawn(name: str, argv: list[str], *, wait: bool = True) -> subprocess.Popen:
        child = subprocess.Popen(  # noqa: S603 -- only fixed harmless fixtures defined below
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        processes.append(child)
        cases.setdefault(name, []).append(child.pid)
        if wait:
            stdout, stderr = child.communicate(timeout=4)
            if child.returncode != 0:
                raise RuntimeError(f"Safe fixture failed: {name}, exit={child.returncode}")
            outputs[name] = stdout.decode().strip()[:1024]
            if stderr:
                raise RuntimeError(f"Safe fixture emitted stderr: {name}")
        return child

    try:
        async with sessions() as session:
            await session.execute(text("SET TRANSACTION READ ONLY"))
            device_id = await session.scalar(
                select(Device.id).where(Device.external_id == external_id)
            )
        if device_id is None:
            raise RuntimeError("The local device is not enrolled in this database")
        with tempfile.TemporaryDirectory(prefix="aegisx-safe-validation-") as directory:
            owned = Path(directory)
            listener = spawn(
                "benign_long_listener",
                [
                    sys.executable,
                    "-c",
                    "import socket,time; s=socket.socket(); s.bind(('127.0.0.1',0)); "
                    "s.listen(1); print(s.getsockname()[1],flush=True); time.sleep(75)",
                ],
                wait=False,
            )
            with selectors.DefaultSelector() as selector:
                selector.register(listener.stdout, selectors.EVENT_READ)
                if not selector.select(timeout=4):
                    raise RuntimeError("Loopback fixture did not become ready")
                long_port = int(listener.stdout.readline().decode().strip())

            spawn("short_process", ["/usr/bin/true"])
            for _ in range(32):
                spawn("bounded_burst_32", ["/usr/bin/true"])
            spawn("shell_exec_chain", ["/bin/sh", "-c", "exec /usr/bin/true"])
            spawn(
                "encoded_harmless_interpreter",
                [sys.executable, "-c", "import base64; exec(base64.b64decode('cGFzcw=='))"],
            )
            copied = owned / "temporary-program"
            shutil.copy2("/usr/bin/true", copied)
            spawn("temporary_executable", [str(copied)])
            spawn(
                "privilege_attempt_denied_by_os",
                [
                    sys.executable,
                    "-c",
                    "import os\ntry:\n os.setuid(0)\nexcept PermissionError:\n print('DENIED')\n"
                    "else:\n raise SystemExit(2)\n",
                ],
            )
            if outputs["privilege_attempt_denied_by_os"] != "DENIED":
                raise RuntimeError("Privilege probe did not return its expected denied result")
            spawn(
                "owned_file_rename_simulation",
                [
                    sys.executable,
                    "-c",
                    "from pathlib import Path; import sys; p=Path(sys.argv[1]); "
                    "[(p/f'safe-{i}.txt').write_text('harmless fixture') for i in range(16)]; "
                    "[(p/f'safe-{i}.txt').rename(p/f'safe-{i}.renamed') for i in range(16)]",
                    str(owned),
                ],
            )
            spawn(
                "threads_not_processes",
                [
                    sys.executable,
                    "-c",
                    "import threading,json; ids=[]\n"
                    "def work(): ids.append(threading.get_native_id())\n"
                    "ts=[threading.Thread(target=work) for _ in range(8)]\n"
                    "[t.start() for t in ts]; [t.join() for t in ts]; print(json.dumps(ids))",
                ],
            )
            thread_ids = json.loads(outputs["threads_not_processes"])
            signal_child = spawn(
                "owned_child_sigterm",
                [sys.executable, "-c", "import time; time.sleep(5)"],
                wait=False,
            )
            await asyncio.sleep(0.2)
            signal_child.send_signal(signal.SIGTERM)
            signal_child.communicate(timeout=3)
            spawn(
                "short_loopback_listener",
                [
                    sys.executable,
                    "-c",
                    "import socket,time; s=socket.socket(); s.bind(('127.0.0.1',0)); "
                    "s.listen(1); print(s.getsockname()[1]); time.sleep(0.1)",
                ],
            )
            short_port = int(outputs["short_loopback_listener"])
            target_pids = [pid for values in cases.values() for pid in values]
            deadline = time.monotonic() + 145
            next_progress = time.monotonic()
            events: list[Event] = []
            network_events: list[Event] = []
            gaps: list[Event] = []
            observed_states: set[str] = set()
            while time.monotonic() < deadline:
                observed_states.add(runtime_summary(runtime))
                async with sessions() as session:
                    await session.execute(text("SET TRANSACTION READ ONLY"))
                    events = list(
                        await session.scalars(
                            select(Event)
                            .where(
                                Event.device_id == device_id,
                                Event.timestamp >= started,
                                Event.process_id.in_(target_pids),
                                Event.source == "process_ebpf",
                            )
                            .order_by(Event.timestamp, Event.id)
                            .limit(2000)
                        )
                    )
                    network_events = list(
                        await session.scalars(
                            select(Event)
                            .where(
                                Event.device_id == device_id,
                                Event.timestamp >= started,
                                Event.local_ip == "127.0.0.1",
                                Event.local_port.in_([long_port, short_port]),
                            )
                            .limit(50)
                        )
                    )
                    gaps = list(
                        await session.scalars(
                            select(Event)
                            .where(
                                Event.device_id == device_id,
                                Event.timestamp >= started,
                                Event.event_type == "telemetry.coverage_gap",
                            )
                            .limit(50)
                        )
                    )
                exit_pids = {
                    event.process_id for event in events if event.event_type == "process.exited"
                }
                closed = any(
                    e.local_port == long_port and e.event_type == "network.listener_closed"
                    for e in network_events
                )
                if set(target_pids) <= exit_pids and closed:
                    break
                if time.monotonic() >= next_progress:
                    print(
                        f"Waiting for batched evidence: lifecycle={len(events)}, "
                        f"listener_transitions={len(network_events)}",
                        flush=True,
                    )
                    next_progress = time.monotonic() + 15
                await asyncio.sleep(2)

            failures: list[str] = []
            for name, pids in cases.items():
                rows = [e for e in events if e.process_id in pids]
                valid = True
                for pid in pids:
                    process_rows = [e for e in rows if e.process_id == pid]
                    counts = Counter(e.event_type for e in process_rows)
                    identities = {
                        (str(e.process_boot_id), e.process_start_time_ns) for e in process_rows
                    }
                    expected_execs = 2 if name == "shell_exec_chain" else 1
                    valid &= (
                        counts["process.started"] == 1
                        and counts["process.exited"] == 1
                        and counts["process.exec_observed"] >= expected_execs
                        and len(identities) == 1
                        and all(
                            e.process_boot_id is not None and e.process_start_time_ns is not None
                            for e in process_rows
                        )
                    )
                report["capture_cases"][name] = {
                    "capture_pass": valid,
                    "pids": pids,
                    "event_count": len(rows),
                    "evidence_ids": [str(e.id) for e in rows],
                }
                if not valid:
                    failures.append(name)
            async with sessions() as session:
                await session.execute(text("SET TRANSACTION READ ONLY"))
                thread_events = list(
                    await session.scalars(
                        select(Event.id).where(
                            Event.device_id == device_id,
                            Event.timestamp >= started,
                            Event.process_id.in_(thread_ids),
                            Event.source == "process_ebpf",
                        )
                    )
                )
                source_ids = [e.id for e in [*events, *network_events]]
                detections = list(
                    await session.scalars(
                        select(Detection).where(Detection.source_event_id.in_(source_ids))
                    )
                )
                candidates = list(
                    await session.scalars(
                        select(CorrelationCandidate)
                        .join(correlation_candidate_events)
                        .where(correlation_candidate_events.c.event_id.in_(source_ids))
                        .distinct()
                    )
                )

            opened = [
                e
                for e in network_events
                if e.local_port == long_port and e.event_type == "network.listener_opened"
            ]
            closed_events = [
                e
                for e in network_events
                if e.local_port == long_port and e.event_type == "network.listener_closed"
            ]
            listener_detections = [
                d for d in detections if d.source_event_id in {e.id for e in opened}
            ]
            listener_valid = (
                len(opened) == len(closed_events) == len(listener_detections) == 1
                and listener_detections[0].severity == "low"
                and listener_detections[0].score_contribution == 5
            )
            if not listener_valid:
                failures.append("benign_listener_transition_detection")
            if thread_events:
                failures.append("threads_mislabeled_as_processes")
            if gaps:
                failures.append("coverage_gaps_during_run")
            if any(d.severity in {"high", "critical"} for d in detections):
                failures.append("benign_false_positive")

            journal = sqlite3.connect(f"file:{state / 'outbox.sqlite3'}?mode=ro", uri=True)
            try:
                journal_valid = True
                for event in events:
                    row = journal.execute(
                        "SELECT payload, payload_hash, delivery_state "
                        "FROM local_events WHERE event_id=?",
                        (str(event.id),),
                    ).fetchone()
                    journal_valid &= bool(
                        row
                        and row[2] == "ACKED"
                        and hashlib.sha256(row[0].encode()).hexdigest() == row[1]
                        and equivalent_data(json.loads(row[0])["data"], event.data)
                    )
            finally:
                journal.close()
            if not journal_valid:
                failures.append("journal_api_evidence_mismatch")
            report.update(
                {
                    "completed_at": datetime.now(UTC).isoformat(),
                    "capture_failures": failures,
                    "journal_api_match": journal_valid,
                    "thread_events": len(thread_events),
                    "coverage_gaps": len(gaps),
                    "runtime_observations": sorted(observed_states),
                    "long_listener": {
                        "port": long_port,
                        "pass": listener_valid,
                        "evidence_ids": [
                            str(e.id) for e in network_events if e.local_port == long_port
                        ],
                    },
                    "short_listener": {
                        "port": short_port,
                        "network_events": len(
                            [e for e in network_events if e.local_port == short_port]
                        ),
                        "limitation": "Network polling may miss a listener lasting 0.1 seconds",
                    },
                    "detections": [
                        {
                            "id": str(d.id),
                            "rule": d.rule_id,
                            "severity": d.severity,
                            "score": d.score_contribution,
                        }
                        for d in detections
                    ],
                    "candidates": [
                        {"id": str(c.id), "confidence": c.confidence, "score": c.aggregate_score}
                        for c in candidates
                    ],
                    "privilege_probe": (
                        "OS denied setuid(0); AegisX does not observe the setuid syscall"
                    ),
                    "threat_detection_limit": (
                        "Only bounded exec-path context signals exist; no malware verdict, "
                        "encoded-script, credential-transition or file-behavior coverage"
                    ),
                }
            )
            output = state / f"safe-validation-{started.strftime('%Y%m%dT%H%M%SZ')}.json"
            await asyncio.to_thread(save_report, output, report)
            print(
                json.dumps(
                    {
                        "report": str(output),
                        "capture_failures": failures,
                        "detections": report["detections"],
                        "candidates": report["candidates"],
                    },
                    indent=2,
                )
            )
            return 1 if failures else 0
    finally:
        for child in processes:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
        await engine.dispose()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
