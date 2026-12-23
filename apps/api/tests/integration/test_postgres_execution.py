"""Execution pack through real ingestion, deduplication and console evidence reads."""

# ruff: noqa: S108 -- synthetic path strings, no files created

import asyncio
import json
import os
import sys
from datetime import UTC, datetime
from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import delete, func, select

from aegisx_api.config import Settings
from aegisx_api.main import create_app
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.models.incident import Incident
from aegisx_api.operator.repository import OperatorRepository


@pytest.mark.integration
@pytest.mark.asyncio
async def test_execution_pack_persists_idempotently_with_console_evidence_on_postgresql() -> None:
    database_url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if database_url is None:
        pytest.skip("AEGISX_TEST_POSTGRES_URL is not configured")
    assert database_url.startswith("postgresql+asyncpg://")
    app = create_app(Settings(_env_file=None, environment="test", database_url=database_url))
    now = datetime.now(UTC)
    fixture_device_name = f"Benign execution fixture {uuid4()}"
    fixtures = [
        ("/usr/bin/true", 1000, None),
        ("/tmp/developer-program", 1000, "EXEC_TEMP_PATH"),
        ("/var/tmp/installer", 0, "EXEC_TEMP_PATH_UID0"),
        ("/proc/self/fd/3", 1000, "EXEC_FD_PATH"),
        ("/tmp/" + "'" * 4091, 1000, "EXEC_TEMP_PATH"),
    ]
    events = [
        {
            "id": str(uuid4()),
            "schema_version": 1,
            "timestamp": now.isoformat(),
            "event_type": "process.exec_observed",
            "source": "process_ebpf",
            "severity_hint": "normal",
            "metadata": {},
            "data": {
                "pid": 4242 + index,
                "ppid": 1,
                "name": "true",
                "executable": path,
                "uid": uid,
                "executed_at": now.isoformat(),
                "boot_id": str(uuid4()),
                "process_start_time_ns": 1000,
                "kernel_event_time_ns": 2000,
            },
        }
        for index, (path, uid, _) in enumerate(fixtures)
    ]
    async with app.router.lifespan_context(app):
        device_id = None
        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://test",
            ) as client:
                registered = await client.post(
                    "/api/v1/devices/register",
                    json={
                        "external_id": f"execution-pack-{uuid4()}",
                        "name": fixture_device_name,
                        "os": "Linux",
                        "os_version": "test",
                        "kernel": "test",
                        "architecture": "x86_64",
                    },
                )
                assert registered.status_code == 201
                headers = {"Authorization": f"Bearer {registered.json()['token']}"}
                device_id = UUID(registered.json()["device"]["id"])
                response = await client.post(
                    "/api/v1/telemetry/events",
                    headers=headers,
                    json={"events": events},
                )
                assert response.status_code == 202, response.text
                assert response.json() == {"accepted": 5, "duplicates": 0}
                replay = await client.post(
                    "/api/v1/telemetry/events",
                    headers=headers,
                    json={"events": events},
                )
                assert replay.json() == {"accepted": 0, "duplicates": 5}
            async with app.state.session_factory() as session:
                persisted = list(
                    await session.scalars(select(Detection).where(Detection.device_id == device_id))
                )
                assert len(persisted) == 4
                by_event = {str(row.source_event_id): row for row in persisted}
                for envelope, (path, _, rule_id) in zip(events, fixtures, strict=True):
                    event_id = UUID(envelope["id"])
                    event = await session.get(Event, event_id)
                    assert event is not None and event.executable == path
                    if rule_id is None:
                        assert str(event_id) not in by_event
                        continue
                    row = by_event[str(event_id)]
                    assert row.rule_id == rule_id
                    assert row.evidence_event_ids == [str(event_id)]
                    assert len(row.reason) <= 2048
                    assert "not proof of malware" in row.reason
                    # Shared severity policy: scores 10..29 are low, including 20.
                    expected = ("low", 20) if rule_id == "EXEC_TEMP_PATH_UID0" else ("low", 10)
                    assert (row.severity, row.score_contribution) == expected
                for model in (CorrelationCandidate, Incident):
                    assert (
                        await session.scalar(
                            select(func.count())
                            .select_from(model)
                            .where(model.device_id == device_id)
                        )
                        == 0
                    )
            repository = OperatorRepository(app.state.session_factory)
            snapshot = await repository.load()
            groups = [g for g in snapshot.overview.detection_groups if g.device_id == device_id]
            assert {g.rule_id: g.match_count for g in groups} == {
                "EXEC_TEMP_PATH": 2,
                "EXEC_TEMP_PATH_UID0": 1,
                "EXEC_FD_PATH": 1,
            }
            for group in groups:
                rows = await repository.load_detection_group(device_id, group.rule_id)
                assert len(rows) == group.match_count
                for row in rows:
                    evidence = await repository.load_event(row.source_event_id)
                    assert evidence is not None
                    assert evidence.event_type == "process.exec_observed"
                    assert evidence.executable is not None

            async def cli(*arguments: str) -> dict:
                process = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-I",
                    "-B",
                    "-m",
                    "aegisx_api.operator.cli",
                    *arguments,
                    "--json",
                    env={**os.environ, "DATABASE_URL": database_url},
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                output, error = await asyncio.wait_for(process.communicate(), 15)
                assert process.returncode == 0, error.decode()
                return json.loads(output)

            page = await cli("detections", "--device", str(device_id), "--rule", "EXEC_FD_PATH")
            assert len(page["rows"]) == 1
            detection = page["rows"][0]
            assert detection["rule_id"] == "EXEC_FD_PATH"
            detail = await cli("show", "detection", detection["id"])
            assert detail["item"]["evidence_event_ids"] == [events[3]["id"]]
            source = await cli("show", "event", detail["item"]["source_event_id"])
            assert source["item"]["event_type"] == "process.exec_observed"
            assert source["item"]["executable"] == "/proc/self/fd/3"
        finally:
            if device_id is not None:
                async with app.state.session_factory() as session:
                    await session.execute(delete(Device).where(Device.id == device_id))
                    await session.commit()
