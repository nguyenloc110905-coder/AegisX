"""Actual repeatable-read snapshot consistency on the dedicated PostgreSQL database."""

import os
import sys
from importlib import import_module
from uuid import uuid4

import pytest
from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.models.correlation import correlation_candidate_events
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.models.incident import Incident, incident_events
from tests.decision.test_snapshot import make_graph


@pytest.mark.integration
@pytest.mark.asyncio
async def test_postgres_snapshot_observes_caller_repeatable_read_transaction():
    url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("AEGISX_TEST_POSTGRES_URL is not configured")
    engine = create_async_engine(url, isolation_level="REPEATABLE READ")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    device_id = None
    try:
        async with factory() as writer:
            incident, _ = await make_graph(writer)
            incident_id, device_id = incident.id, incident.device_id
            await writer.commit()
        module = import_module("aegisx_api.decision.snapshot")
        async with factory() as reader:
            initial = await module.load_snapshot(reader, incident_id)
            async with factory() as writer:
                extra = uuid4()
                await writer.execute(
                    insert(Event).values(
                        id=extra,
                        device_id=device_id,
                        schema_version=1,
                        timestamp=initial.assessment.first_evidence_at,
                        event_type="test",
                        source="test",
                        severity_hint="low",
                        data={},
                        metadata_={},
                    )
                )
                await writer.execute(
                    insert(incident_events).values(incident_id=incident_id, event_id=extra)
                )
                await writer.execute(
                    update(Incident).where(Incident.id == incident_id).values(risk_score=41)
                )
                await writer.commit()
            stable = await module.load_snapshot(reader, incident_id)
            assert stable == initial
            await reader.commit()
            fresh = await module.load_snapshot(reader, incident_id)
            assert fresh.assessment.risk_score == 41
            assert fresh.assessment.observed_version == initial.assessment.observed_version
            assert len(fresh.evidence) == 4
            assert ("EVENT", extra) in {(ref.kind, ref.id) for ref in fresh.evidence}
    finally:
        try:
            if device_id is not None:
                async with factory() as cleanup:
                    # Exact fixture device only, including failures after setup commit.
                    await cleanup.execute(delete(Device).where(Device.id == device_id))
                    await cleanup.commit()
        finally:
            await engine.dispose()


@pytest.mark.integration
@pytest.mark.asyncio
@pytest.mark.parametrize("broken", ["cap", "json_scalar", "json_oversized", "candidate_chain"])
async def test_postgres_snapshot_enforces_bounds_and_source_chains(broken):
    url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("AEGISX_TEST_POSTGRES_URL is not configured")
    engine = create_async_engine(url)
    module = import_module("aegisx_api.decision.snapshot")
    try:
        async with async_sessionmaker(engine, expire_on_commit=False)() as session:
            incident, candidate = await make_graph(session)
            if broken == "cap":
                rows = [
                    dict(
                        id=uuid4(),
                        device_id=incident.device_id,
                        schema_version=1,
                        timestamp=incident.first_evidence_at,
                        event_type="test",
                        source="test",
                        severity_hint="low",
                        data={},
                        metadata_={},
                    )
                    for _ in range(998)
                ]
                await session.execute(insert(Event), rows)
                await session.execute(
                    insert(incident_events),
                    [dict(incident_id=incident.id, event_id=row["id"]) for row in rows[:997]],
                )
                assert len((await module.load_snapshot(session, incident.id)).evidence) == 1000
                await session.execute(
                    insert(incident_events).values(incident_id=incident.id, event_id=rows[-1]["id"])
                )
                expected = module.EvidenceLimitExceededError
            elif broken == "json_scalar":
                await session.execute(
                    update(Detection)
                    .where(Detection.id == candidate.detections[0].id)
                    .values(evidence_event_ids="malformed")
                )
                expected = module.InvalidEvidenceGraphError
            elif broken == "json_oversized":
                await session.execute(
                    update(Detection)
                    .where(Detection.id == candidate.detections[0].id)
                    .values(evidence_event_ids=[str(candidate.events[0].id)] * 1001)
                )
                expected = module.EvidenceLimitExceededError
            else:
                await session.execute(
                    delete(correlation_candidate_events).where(
                        correlation_candidate_events.c.candidate_id == candidate.id
                    )
                )
                expected = module.InvalidEvidenceGraphError
            with pytest.raises(expected):
                await module.load_snapshot(session, incident.id)
            # No commit: session close rolls back only this test's private fixtures.
    finally:
        await engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["read", "commit"])
async def test_postgres_snapshot_fixture_cleans_its_committed_graph_on_failure(
    monkeypatch, tmp_path, failure
):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'cleanup.db'}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    monkeypatch.setenv("AEGISX_TEST_POSTGRES_URL", "postgresql+asyncpg://unused/test")
    monkeypatch.setattr(sys.modules[__name__], "create_async_engine", lambda *args, **kw: engine)
    if failure == "read":

        async def failing_read(*args, **kw):
            raise RuntimeError("fixture failure")

        monkeypatch.setattr(
            import_module("aegisx_api.decision.snapshot"), "load_snapshot", failing_read
        )
    else:
        original_commit = AsyncSession.commit
        fail_once = True

        async def failing_commit(session):
            nonlocal fail_once
            await original_commit(session)
            if fail_once:
                fail_once = False
                raise RuntimeError("fixture failure")

        monkeypatch.setattr(AsyncSession, "commit", failing_commit)
    try:
        with pytest.raises(RuntimeError, match="fixture failure"):
            await test_postgres_snapshot_observes_caller_repeatable_read_transaction()
        async with async_sessionmaker(engine)() as session:
            assert await session.scalar(select(func.count()).select_from(Device)) == 0
    finally:
        await engine.dispose()
