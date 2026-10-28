"""Credential evidence on a migrated disposable PostgreSQL database, never live data."""

import asyncio
import copy
import json
import os
import sys
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from conftest import assert_dedicated_test_database
from detection.test_credentials import credential_event
from sqlalchemy import delete, func, select

from aegisx_api.config import Settings
from aegisx_api.main import create_app
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.models.incident import Incident
from aegisx_api.operator.query import Filters, OperatorQueries

API_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("correlation_fails", [False, True])
async def test_postgres_credentials_evidence_replay_and_failure_isolation(
    correlation_fails: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("AEGISX_TEST_POSTGRES_URL is not configured")
    assert url.startswith("postgresql+asyncpg://")
    assert_dedicated_test_database(url)
    migration = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "alembic",
        "-c",
        str(API_ROOT / "alembic.ini"),
        "upgrade",
        "head",
        env={**os.environ, "DATABASE_URL": url},
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    _output, error = await asyncio.wait_for(migration.communicate(), 30)
    assert migration.returncode == 0, error.decode()
    app = create_app(Settings(_env_file=None, environment="test", database_url=url))
    if correlation_fails:

        async def fail(*args, **kwargs):
            raise RuntimeError("private correlation failure detail")

        monkeypatch.setattr(app.state.correlation_service, "correlate", fail)
    source = credential_event()
    base = {
        "id": str(source.id),
        "schema_version": 1,
        "timestamp": source.timestamp.isoformat(),
        "source": source.source,
        "event_type": source.event_type,
        "data": source.data,
    }
    envelopes = [base]
    for case in ("drop", "namespace", "already_zero"):
        item = copy.deepcopy(base)
        item["id"] = str(uuid4())
        if case == "drop":
            item["data"]["before"], item["data"]["after"] = (
                item["data"]["after"],
                item["data"]["before"],
            )
        elif case == "namespace":
            item["data"]["after"]["user_namespace_level"] = 1
        else:
            item["data"]["before"]["euid"] = 0
            item["data"]["after"]["ruid"] = 0
        envelopes.append(item)
    device_id = None
    async with app.router.lifespan_context(app):
        try:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                registered = await client.post(
                    "/api/v1/devices/register",
                    json={
                        "external_id": f"credentials-{uuid4()}",
                        "name": "Authorized credential fixture",
                        "os": "Linux",
                        "os_version": "test",
                        "kernel": "test",
                        "architecture": "x86_64",
                    },
                )
                assert registered.status_code == 201
                device_id = UUID(registered.json()["device"]["id"])
                headers = {"Authorization": f"Bearer {registered.json()['token']}"}
                for expected in (
                    {"accepted": 4, "duplicates": 0},
                    {"accepted": 0, "duplicates": 4},
                ):
                    response = await client.post(
                        "/api/v1/telemetry/events", headers=headers, json={"events": envelopes}
                    )
                    assert response.status_code == 202, response.text
                    assert response.json() == expected
            async with app.state.session_factory() as session:
                evidence = await session.get(Event, source.id)
                assert evidence is not None and evidence.data == source.data
                assert evidence.process_id == source.data["pid"]
                assert evidence.process_boot_id == UUID(source.data["boot_id"])
                assert evidence.process_start_time_ns == source.data["process_start_time_ns"]
                detections = list(
                    await session.scalars(select(Detection).where(Detection.device_id == device_id))
                )
                assert len(detections) == 1
                result = detections[0]
                assert (result.rule_id, result.severity, result.score_contribution) == (
                    "EFFECTIVE_UID_ZERO_TRANSITION",
                    "low",
                    10,
                )
                assert result.source_event_id == source.id
                assert result.evidence_event_ids == [str(source.id)]
                for model in (CorrelationCandidate, Incident):
                    assert (
                        await session.scalar(
                            select(func.count())
                            .select_from(model)
                            .where(model.device_id == device_id)
                        )
                        == 0
                    )
            query = OperatorQueries(app.state.session_factory)
            page = await query.list_rows(
                "events", Filters(device=device_id, event_type="process.credentials_changed")
            )
            assert len(page["rows"]) == 4
            detail = await query.show("event", source.id)
            assert detail is not None and detail["credential_change"] == source.data
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-I",
                "-B",
                "-m",
                "aegisx_api.operator.cli",
                "show",
                "event",
                str(source.id),
                "--json",
                env={**os.environ, "DATABASE_URL": url},
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            output, error = await asyncio.wait_for(process.communicate(), 15)
            assert process.returncode == 0, error.decode()
            assert json.loads(output)["item"]["credential_change"] == source.data
        finally:
            if device_id is not None:
                async with app.state.session_factory() as session:
                    await session.execute(delete(Device).where(Device.id == device_id))
                    await session.commit()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_native_vm_report_matches_authoritative_postgres_evidence_read_only() -> None:
    report_path = os.getenv("AEGISX_NATIVE_CREDENTIAL_REPORT")
    url = os.getenv("AEGISX_NATIVE_CREDENTIAL_POSTGRES_URL")
    if not report_path or not url:
        pytest.skip("requires the private native VM acceptance report and dedicated PostgreSQL")
    assert_dedicated_test_database(url)
    # Reading this generated artifact is the only filesystem action; never use
    # the daily host journal or migrate/delete records in this audit.
    report = await asyncio.to_thread(lambda: json.loads(Path(report_path).read_text()))
    device_id = UUID(report["backend_device_id"])
    events = report["credential_events"]
    expected_matches = {
        event["id"]
        for event in events
        if event["data"]["before"]["euid"] != 0
        and event["data"]["after"]["euid"] == 0
        and event["data"]["before"]["user_namespace_level"]
        == event["data"]["after"]["user_namespace_level"]
        == 0
        and event["data"]["before"]["user_namespace_inum"]
        == event["data"]["after"]["user_namespace_inum"]
    }
    assert len(expected_matches) >= 2  # main and nonleader, both legitimate fixture activity
    app = create_app(Settings(_env_file=None, environment="test", database_url=url))
    async with app.router.lifespan_context(app):
        async with app.state.session_factory() as session:
            for item in events:
                row = await session.get(Event, UUID(item["id"]))
                assert row is not None and row.device_id == device_id
                assert row.data == item["data"]
                assert row.source == "process_ebpf_credentials"
                assert row.process_id == item["data"]["pid"]
                assert row.process_boot_id == UUID(item["data"]["boot_id"])
                assert row.process_start_time_ns == item["data"]["process_start_time_ns"]
                assert row.ingested_at >= row.timestamp
            matches = list(
                await session.scalars(select(Detection).where(Detection.device_id == device_id))
            )
            assert {str(row.source_event_id) for row in matches} == expected_matches
            for row in matches:
                assert (row.rule_id, row.severity, row.score_contribution) == (
                    "EFFECTIVE_UID_ZERO_TRANSITION",
                    "low",
                    10,
                )
                assert row.evidence_event_ids == [str(row.source_event_id)]
            assert (
                await session.scalar(
                    select(func.count()).select_from(Event).where(Event.device_id == device_id)
                )
                == report["backend_accepted_events"]
            )
            for model in (CorrelationCandidate, Incident):
                assert (
                    await session.scalar(
                        select(func.count()).select_from(model).where(model.device_id == device_id)
                    )
                    == 0
                )
        query = OperatorQueries(app.state.session_factory)
        detail = await query.show("event", UUID(events[0]["id"]))
        assert detail is not None and detail["credential_change"] == events[0]["data"]
