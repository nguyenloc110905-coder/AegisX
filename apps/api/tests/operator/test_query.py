import os
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.models.correlation import (
    CorrelationCandidate,
    correlation_candidate_detections,
    correlation_candidate_events,
)
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.models.incident import (
    Incident,
    IncidentStatusTransition,
    incident_correlation_candidates,
    incident_detections,
    incident_events,
)

NOW = datetime(2026, 10, 23, 10, tzinfo=UTC)


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
async def test_filtered_pages_details_evidence_and_no_writes(backend: str) -> None:
    url = "sqlite+aiosqlite://"
    if backend == "postgres":
        url = os.getenv("AEGISX_TEST_POSTGRES_URL", "")
        if not url:
            pytest.skip("AEGISX_TEST_POSTGRES_URL is not configured")
    from aegisx_api.operator.query import Filters, OperatorQueries

    engine = create_async_engine(url)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    if backend == "sqlite":
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    device_id, other_id, candidate_id, incident_id = (uuid4() for _ in range(4))
    events = [UUID(int=i) for i in (801, 802, 803)]
    detections = [UUID(int=i) for i in (901, 902, 903)]
    q = OperatorQueries(factory, now=lambda: NOW)
    try:
        async with factory.begin() as session:
            session.add_all(
                [
                    Device(
                        id=id_,
                        external_id=str(id_),
                        name="test",
                        os="Linux",
                        os_version="test",
                        kernel="test",
                        architecture="x86_64",
                        token_digest=uuid4().hex * 2,
                        is_active=True,
                        last_seen_at=NOW,
                    )
                    for id_ in (device_id, other_id)
                ]
            )
            await session.flush()
            for index, (eid, did) in enumerate(zip(events, detections, strict=True)):
                dev = other_id if index == 2 else device_id
                session.add(
                    Event(
                        id=eid,
                        device_id=dev,
                        schema_version=1,
                        timestamp=NOW,
                        event_type="process.started",
                        source="test",
                        severity_hint="normal",
                        data={"private": "DO_NOT_OUTPUT"},
                        metadata_={},
                        process_id=42,
                    )
                )
                await session.flush()
                session.add(
                    Detection(
                        id=did,
                        device_id=dev,
                        source_event_id=eid,
                        timestamp=NOW,
                        rule_id="TEST_RULE",
                        severity="low",
                        score_contribution=5,
                        reason="Observed, not malware proof",
                        evidence_event_ids=[str(eid)],
                    )
                )
            session.add(
                CorrelationCandidate(
                    id=candidate_id,
                    device_id=device_id,
                    correlation_key=uuid4().hex * 2,
                    strategy_id="TEST",
                    start_timestamp=NOW,
                    end_timestamp=NOW,
                    confidence="low",
                    aggregate_score=5,
                    reason="Related",
                )
            )
            session.add(
                Incident(
                    id=incident_id,
                    device_id=device_id,
                    incident_key=uuid4().hex * 2,
                    policy_id="TEST",
                    policy_version=1,
                    grouping_key=uuid4().hex * 2,
                    title="Test",
                    summary="Evidence",
                    status="OPEN",
                    disposition="UNDETERMINED",
                    severity="low",
                    risk_score=40,
                    confidence="medium",
                    promotion_score_threshold=40,
                    promotion_confidence_threshold="medium",
                    evidence_window_seconds=3600,
                    first_evidence_at=NOW,
                    last_evidence_at=NOW,
                )
            )
            await session.flush()
            for table, values in [
                (
                    correlation_candidate_detections,
                    {"candidate_id": candidate_id, "detection_id": detections[0]},
                ),
                (
                    correlation_candidate_events,
                    {"candidate_id": candidate_id, "event_id": events[0]},
                ),
                (
                    incident_correlation_candidates,
                    {"incident_id": incident_id, "candidate_id": candidate_id},
                ),
                (incident_detections, {"incident_id": incident_id, "detection_id": detections[0]}),
                (incident_events, {"incident_id": incident_id, "event_id": events[0]}),
            ]:
                await session.execute(table.insert().values(**values))
            session.add(
                IncidentStatusTransition(
                    incident_id=incident_id,
                    from_status=None,
                    from_disposition=None,
                    to_status="OPEN",
                    to_disposition="UNDETERMINED",
                    actor_type="system",
                    actor_id=None,
                    reason="Created",
                    occurred_at=NOW,
                    incident_version=1,
                )
            )

        page = await q.list_rows(
            "detections",
            Filters(
                device=device_id, limit=1, since=NOW, until=NOW, severity="low", rule="TEST_RULE"
            ),
        )
        assert [r["id"] for r in page["rows"]] == [str(detections[0])]
        assert page["has_more"] is True
        second = await q.list_rows("detections", Filters(device=device_id, limit=1, offset=1))
        assert [r["id"] for r in second["rows"]] == [str(detections[1])]
        assert second["has_more"] is False
        empty = await q.list_rows(
            "events", Filters(device=device_id, since=NOW + timedelta(seconds=1))
        )
        assert empty["rows"] == []
        assert (await q.list_rows("detections", Filters(device=device_id, rule="NO_RULE")))[
            "rows"
        ] == []
        assert (await q.list_rows("events", Filters(device=device_id, event_type="no.type")))[
            "rows"
        ] == []
        assert (await q.list_rows("incidents", Filters(device=device_id, status="RESOLVED")))[
            "rows"
        ] == []
        for kind in ("events", "detections", "candidates", "incidents"):
            assert (await q.list_rows(kind, Filters(device=device_id)))["rows"]
        device = await q.show("device", device_id)
        assert device is not None and device["telemetry_status"] == "recent"
        assert "token_digest" not in device
        event = await q.show("event", events[0])
        assert event is not None and "data" not in event and "metadata" not in event
        detection = await q.show("detection", detections[0])
        assert detection is not None and detection["source_event_id"] == str(events[0])
        assert detection["evidence_event_ids"] == [str(events[0])]
        candidate = await q.show("candidate", candidate_id)
        assert candidate is not None
        assert candidate["evidence"]["events"]["ids"] == [str(events[0])]
        incident = await q.show("incident", incident_id)
        assert incident is not None
        assert incident["evidence"]["candidates"]["ids"] == [str(candidate_id)]
        assert incident["timeline"]["rows"][0]["to_status"] == "OPEN"
        assert await q.show("incident", uuid4()) is None
        async with factory() as session:
            assert (
                await session.scalar(
                    select(func.count()).select_from(Event).where(Event.device_id == device_id)
                )
                == 2
            )
    finally:
        async with factory.begin() as session:
            for model in (
                IncidentStatusTransition,
                Incident,
                CorrelationCandidate,
                Detection,
                Event,
                Device,
            ):
                if model is IncidentStatusTransition:
                    await session.execute(
                        model.__table__.delete().where(model.incident_id == incident_id)
                    )
                elif model is Device:
                    await session.execute(
                        model.__table__.delete().where(model.id.in_((device_id, other_id)))
                    )
                else:
                    await session.execute(
                        model.__table__.delete().where(model.device_id.in_((device_id, other_id)))
                    )
        await engine.dispose()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"limit": 0},
        {"limit": 201},
        {"offset": -1},
        {"since": datetime(2026, 1, 1)},
        {"since": NOW, "until": NOW - timedelta(seconds=1)},
    ],
)
def test_invalid_query_bounds_refuse(kwargs: dict[str, object]) -> None:
    from aegisx_api.operator.query import Filters

    with pytest.raises(ValueError):
        Filters(**kwargs)
