import asyncio
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.detection.rules.execution import FileDescriptorPathExecutionRule
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event


@pytest.mark.asyncio
async def test_fd_summary_real_cli_empty_text_json_bounds_and_sanitized_failure(
    tmp_path: Path,
) -> None:
    url = f"sqlite+aiosqlite:///{tmp_path / 'summary.sqlite3'}"
    engine = create_async_engine(url)
    async with engine.begin() as c:
        await c.run_sync(Base.metadata.create_all)
    await engine.dispose()

    async def invoke(*args: str, database: str = url):
        p = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "aegisx_api.operator.cli",
            "fd-summary",
            *args,
            cwd=tmp_path,
            env={**os.environ, "DATABASE_URL": database},
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(p.communicate(), 15)
        return p.returncode, out.decode(), err.decode()

    code, out, err = await invoke("--json")
    assert code == 0 and not err
    result = json.loads(out)
    assert result["kind"] == "fd-summary" and result["version"] == 1
    assert result["groups"] == [] and result["examined_detections"] == 0
    assert result["scan_truncated"] is False and result["groups_truncated"] is False
    code, out, _ = await invoke()
    assert code == 0 and "examined=0" in out and "scan_truncated=false" in out
    assert "No matching" in out
    engine = create_async_engine(url)
    dev, boot = uuid4(), uuid4()
    rule = FileDescriptorPathExecutionRule()
    async with async_sessionmaker(engine).begin() as s:
        s.add(
            Device(
                id=dev,
                external_id=str(dev),
                name="SECRET_DEVICE",
                os="Linux",
                os_version="test",
                kernel="test",
                architecture="x86_64",
                token_digest="SECRET_TOKEN",  # noqa: S106 -- recognizable non-secret fixture
            )
        )
        await s.flush()
        for _ in range(3):
            e = Event(
                id=uuid4(),
                device_id=dev,
                schema_version=1,
                timestamp=datetime.now(UTC) - timedelta(seconds=1),
                event_type="process.exec_observed",
                source="process_ebpf",
                severity_hint="low",
                process_boot_id=boot,
                process_id=42,
                process_start_time_ns=100,
                kernel_event_time_ns=200,
                executable="/dev/fd/3",
                metadata_={"private": "SECRET_METADATA"},
                data={
                    "pid": 42,
                    "uid": 1000,
                    "boot_id": str(boot),
                    "process_start_time_ns": 100,
                    "kernel_event_time_ns": 200,
                    "executable": "/dev/fd/3",
                },
            )
            match = rule.evaluate(e)
            assert match is not None
            s.add(e)
            await s.flush()
            s.add(
                Detection(
                    device_id=dev,
                    source_event_id=e.id,
                    timestamp=e.timestamp,
                    rule_id=rule.rule_id,
                    severity=rule.severity,
                    score_contribution=rule.score_contribution,
                    reason=match.reason,
                    evidence_event_ids=[str(e.id)],
                )
            )
    await engine.dispose()
    code, out, _ = await invoke("--json")
    filled = json.loads(out)
    assert code == 0 and filled["examined_detections"] == 3
    row = filled["groups"][0]
    assert row["match_count"] == 3 and row["process_incarnations"] == 1
    assert row["severity"] == "low" and row["score_contribution"] == 10
    assert "SECRET" not in out
    code, out, _ = await invoke()
    assert code == 0 and "match_count=3" in out and "process_incarnations=1" in out
    assert "aegisx show detection" in out and "aegisx show event" in out
    assert "SECRET" not in out
    code, out, _ = await invoke("--json", "--scan-limit", "1")
    assert code == 0 and json.loads(out)["scan_truncated"] is True
    for args in (
        ("--scan-limit", "0"),
        ("--scan-limit", "20001"),
        ("--limit", "201"),
        ("--since", "2026-01-01T00:00:00Z", "--until", "2026-01-09T00:00:00Z"),
        ("--since", "2026-01-01T00:00:00"),
    ):
        code, _, err = await invoke(*args)
        assert code == 2 and "error:" in err and "Traceback" not in err
    code, out, err = await invoke(
        "--json", database="postgresql+asyncpg://user:SECRET@127.0.0.1:1/no_db"
    )
    assert code == 1 and not err and json.loads(out)["error"] == "QUERY_UNAVAILABLE"
    assert "SECRET" not in out and "Traceback" not in out
