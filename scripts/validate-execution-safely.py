"""Harmless owned exec fixtures against the running local stack; no root or malware.

Run: uv run --project apps/api python scripts/validate-execution-safely.py
Database and journal reads are read-only. UID-0 is tested synthetically, not on this host.
"""

import asyncio
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from aegisx_api.config import Settings
from aegisx_api.console.main import LocalAgentSettings
from aegisx_api.console.repository import ConsoleRepository
from aegisx_api.console.runtime import runtime_summary
from aegisx_api.models.correlation import correlation_candidate_events
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.models.incident import incident_events
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine


def print_results(checks: dict[str, bool], failures: list[str], report: Path) -> None:
    pass


def cli() -> int:
    return 0


def _save(path: Path, report: dict) -> None:
    with open(path, "x", opener=lambda target, flags: os.open(target, flags, 0o600)) as stream:
        json.dump(report, stream, indent=2)


async def main() -> int:
    if os.geteuid() == 0:
        raise RuntimeError("Run as your regular user; this test never needs sudo")
    state = LocalAgentSettings().state_directory.expanduser()
    runtime = state / "agent-runtime.json"
    if "Enhanced realtime healthy" not in runtime_summary(runtime):
        raise RuntimeError("Start aegisx run and wait for Enhanced realtime healthy first")
    external_id = json.loads((state / "identity.json").read_text())["external_id"]
    engine = create_async_engine(Settings().database_url)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    started = datetime.now(UTC)
    cases: dict[str, int] = {}
    failures: list[str] = []
    try:
        async with sessions() as session:
            await session.execute(text("SET TRANSACTION READ ONLY"))
            device_id = await session.scalar(
                select(Device.id).where(Device.external_id == external_id)
            )
        if device_id is None:
            raise RuntimeError("Local device is not enrolled")
        with tempfile.TemporaryDirectory(prefix="aegisx-execution-proof-") as directory:
            copied = Path(directory) / "harmless-true"
            shutil.copy2("/usr/bin/true", copied)
            fixtures = {
                "normal": ["/usr/bin/true"],
                "temporary": [str(copied)],
                "fd": [
                    sys.executable,
                    "-c",
                    "import os; fd=os.open('/usr/bin/true',os.O_RDONLY); "
                    "os.set_inheritable(fd,True); p='/proc/self/fd/'+str(fd); "
                    "os.execve(p,[p],os.environ)",
                ],
            }
            for name, argv in fixtures.items():
                child = await asyncio.create_subprocess_exec(
                    *argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                cases[name] = child.pid
                try:
                    _, stderr = await asyncio.wait_for(child.communicate(), timeout=5)
                except TimeoutError:
                    child.kill()
                    await child.wait()
                    raise
                if child.returncode != 0 or stderr:
                    raise RuntimeError(f"Harmless fixture failed: {name}")
            events: list[Event] = []
            detections: list[Detection] = []
            runtime_observations: set[str] = set()
            deadline = time.monotonic() + 100
            while time.monotonic() < deadline:
                runtime_observations.add(runtime_summary(runtime))
                async with sessions() as session:
                    await session.execute(text("SET TRANSACTION READ ONLY"))
                    events = list(
                        await session.scalars(
                            select(Event)
                            .where(
                                Event.device_id == device_id,
                                Event.timestamp >= started,
                                Event.source == "process_ebpf",
                                Event.process_id.in_(cases.values()),
                            )
                            .limit(100)
                        )
                    )
                    detections = list(
                        await session.scalars(
                            select(Detection).where(
                                Detection.source_event_id.in_([e.id for e in events]),
                            )
                        )
                    )
                exited = {e.process_id for e in events if e.event_type == "process.exited"}
                if set(cases.values()) <= exited:
                    break
                print(f"Waiting for batched capture/detection: events={len(events)}", flush=True)
                await asyncio.sleep(5)
            checks: dict[str, bool] = {}
            for name, pid in cases.items():
                rows = [e for e in events if e.process_id == pid]
                matches = [d for d in detections if d.source_event_id in {e.id for e in rows}]
                expected = {"normal": [], "temporary": ["EXEC_TEMP_PATH"], "fd": ["EXEC_FD_PATH"]}[
                    name
                ]
                execs = [e for e in rows if e.event_type == "process.exec_observed"]
                if name == "fd":
                    expected_execs = [
                        e
                        for e in execs
                        if e.executable is not None
                        and e.executable.startswith("/proc/self/fd/")
                        and e.executable.removeprefix("/proc/self/fd/").isdigit()
                    ]
                else:
                    expected_path = "/usr/bin/true" if name == "normal" else str(copied)
                    expected_execs = [e for e in execs if e.executable == expected_path]
                checks[name] = (
                    {"process.started", "process.exec_observed", "process.exited"}
                    <= {e.event_type for e in rows}
                    and sum(e.event_type == "process.started" for e in rows) == 1
                    and sum(e.event_type == "process.exited" for e in rows) == 1
                    and len({(e.process_boot_id, e.process_start_time_ns) for e in rows}) == 1
                    and all(
                        e.process_boot_id is not None and e.process_start_time_ns is not None
                        for e in rows
                    )
                    and len(expected_execs) == 1
                    and all(d.source_event_id in {e.id for e in expected_execs} for d in matches)
                    and sorted(d.rule_id for d in matches) == expected
                    and all(d.severity == "low" and d.score_contribution == 10 for d in matches)
                    and all(d.evidence_event_ids == [str(d.source_event_id)] for d in matches)
                )
                if not checks[name]:
                    failures.append(name)
            runtime_observations.add(runtime_summary(runtime))
            if any("Enhanced realtime healthy" not in value for value in runtime_observations):
                failures.append("realtime_unhealthy_during_run")
            async with sessions() as session:
                await session.execute(text("SET TRANSACTION READ ONLY"))
                ids = [e.id for e in events]
                for table in (correlation_candidate_events, incident_events):
                    if await session.scalar(
                        select(table.c.event_id).where(table.c.event_id.in_(ids)).limit(1)
                    ):
                        failures.append("unexpected_candidate_or_incident")
                if await session.scalar(
                    select(Event.id)
                    .where(
                        Event.device_id == device_id,
                        Event.timestamp >= started,
                        Event.event_type == "telemetry.coverage_gap",
                    )
                    .limit(1)
                ):
                    failures.append("coverage_gap_during_run")
            journal_valid = True
            journal = sqlite3.connect(f"file:{state / 'outbox.sqlite3'}?mode=ro", uri=True)
            try:
                for event in events:
                    row = journal.execute(
                        "SELECT payload,payload_hash,delivery_state "
                        "FROM local_events WHERE event_id=?",
                        (str(event.id),),
                    ).fetchone()
                    journal_valid &= bool(
                        row
                        and row[2] == "ACKED"
                        and hashlib.sha256(row[0].encode()).hexdigest() == row[1]
                        and json.loads(row[0])["data"]["pid"] == event.process_id
                    )
            finally:
                journal.close()
            if not events or not journal_valid:
                failures.append("journal_checksum_or_ack")
            repository = ConsoleRepository(sessions)
            console_ids = set()
            for rule_id in ("EXEC_TEMP_PATH", "EXEC_FD_PATH"):
                rows = await repository.load_detection_group(device_id, rule_id)
                for row in rows:
                    console_ids.add(row.id)
                    if (
                        row.id in {d.id for d in detections}
                        and await repository.load_event(row.source_event_id) is None
                    ):
                        failures.append("console_missing_evidence")
            if not {d.id for d in detections} <= console_ids:
                failures.append("console_missing_detection")
            report = {
                "started_at": started.isoformat(),
                "completed_at": datetime.now(UTC).isoformat(),
                "checks": checks,
                "failures": failures,
                "pids": cases,
                "event_count": len(events),
                "evidence_ids": [str(e.id) for e in events],
                "journal_checksum_ack": journal_valid,
                "runtime": runtime_summary(runtime),
                "runtime_observations": sorted(runtime_observations),
                "detections": [
                    {
                        "id": str(d.id),
                        "rule": d.rule_id,
                        "severity": d.severity,
                        "score": d.score_contribution,
                        "event_id": str(d.source_event_id),
                    }
                    for d in detections
                ],
                "uid_zero": "Synthetic PostgreSQL integration only; no root fixture executed",
                "limitations": "Harmless signal validation, not a malware detection benchmark",
            }
            output = state / f"execution-proof-{started.strftime('%Y%m%dT%H%M%SZ')}.json"
            await asyncio.to_thread(_save, output, report)
            print(
                json.dumps(
                    {"report": str(output), "checks": checks, "failures": failures}, indent=2
                )
            )
            return 1 if failures else 0
    finally:
        await engine.dispose()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
