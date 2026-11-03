from copy import deepcopy
from uuid import UUID, uuid4

import pytest
import test_postgres_provenance
from correlation.test_exec_credentials import pair
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload
from structlog.testing import capture_logs

from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.detection import Detection
from aegisx_api.models.event import Event
from aegisx_api.models.incident import Incident

database_client = test_postgres_provenance.database_client


def payloads():
    return [
        {
            "id": str(item.source_event_id),
            "schema_version": 1,
            "timestamp": item.source_event.timestamp.isoformat(),
            "event_type": item.source_event.event_type,
            "source": item.source_event.source,
            "data": deepcopy(item.source_event.data),
        }
        for item in pair()
    ]


@pytest.mark.parametrize("order", ["batch", "forward", "reverse"])
async def test_sequence_persists_exact_pair_in_either_offline_arrival_order(database_client, order):
    app, client, headers, device_id = database_client
    events = payloads()
    batches = (
        [events]
        if order == "batch"
        else [[event] for event in (events if order == "forward" else events[::-1])]
    )
    for batch in batches:
        response = await client.post(
            "/api/v1/telemetry/events", headers=headers, json={"events": batch}
        )
        assert response.status_code == 202, response.text
    replay = await client.post("/api/v1/telemetry/events", headers=headers, json={"events": events})
    assert replay.json() == {"accepted": 0, "duplicates": 2}
    async with app.state.session_factory() as session:
        rows = list(
            await session.scalars(
                select(CorrelationCandidate)
                .where(CorrelationCandidate.device_id == device_id)
                .options(
                    selectinload(CorrelationCandidate.events),
                    selectinload(CorrelationCandidate.detections),
                )
            )
        )
        assert len(rows) == 1
        candidate = rows[0]
        assert (candidate.strategy_id, candidate.confidence, candidate.aggregate_score) == (
            "EXEC_CONTEXT_THEN_EUID_ZERO",
            "low",
            20,
        )
        assert {event.id for event in candidate.events} == {UUID(event["id"]) for event in events}
        assert {d.source_event_id for d in candidate.detections} == {
            UUID(event["id"]) for event in events
        }
        assert "authorization unknown" in candidate.reason and "listener" not in candidate.reason
        assert (
            await session.scalar(
                select(func.count()).select_from(Incident).where(Incident.device_id == device_id)
            )
            == 0
        )
        original_ids = {event.id for event in candidate.events}
    repeated = deepcopy(events)
    for event in repeated:
        event["id"] = str(uuid4())
    response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json={"events": repeated}
    )
    assert response.json() == {"accepted": 2, "duplicates": 0}
    async with app.state.session_factory() as session:
        rows = list(
            await session.scalars(
                select(CorrelationCandidate)
                .where(CorrelationCandidate.device_id == device_id)
                .options(selectinload(CorrelationCandidate.events))
            )
        )
        assert len(rows) == 1
        assert rows[0].aggregate_score == 20
        assert {event.id for event in rows[0].events} == original_ids


@pytest.mark.parametrize("identities", [32, 33])
async def test_anchor_identity_budget_is_explicit_and_evidence_survives(
    database_client, identities
):
    app, client, headers, device_id = database_client
    first, _ = payloads()
    events = []
    for index in range(identities):
        event = deepcopy(first)
        event["id"] = str(uuid4())
        event["data"]["pid"] = 1000 + index
        events.append(event)
    with capture_logs() as logs:
        response = await client.post(
            "/api/v1/telemetry/events", headers=headers, json={"events": events}
        )
    assert response.status_code == 202, response.text
    failures = [
        entry
        for entry in logs
        if entry.get("failure_category") == "CorrelationEvidenceLimitExceededError"
    ]
    assert bool(failures) is (identities == 33)
    if failures:
        assert failures[0]["evidence_committed"] is True
    async with app.state.session_factory() as session:
        for model in (Event, Detection):
            assert (
                await session.scalar(
                    select(func.count()).select_from(model).where(model.device_id == device_id)
                )
                == identities
            )


@pytest.mark.parametrize("rows", [128, 129])
async def test_detection_lookup_budget_refuses_instead_of_partial_candidate(database_client, rows):
    app, client, headers, device_id = database_client
    first, last = payloads()
    events = []
    for _ in range(rows - 1):
        event = deepcopy(first)
        event["id"] = str(uuid4())
        events.append(event)
    events.append(last)
    with capture_logs() as logs:
        for offset in range(0, len(events), 100):
            response = await client.post(
                "/api/v1/telemetry/events",
                headers=headers,
                json={"events": events[offset : offset + 100]},
            )
            assert response.status_code == 202, response.text
    assert response.status_code == 202, response.text
    failures = [
        entry
        for entry in logs
        if entry.get("failure_category") == "CorrelationEvidenceLimitExceededError"
    ]
    assert bool(failures) is (rows == 129)
    async with app.state.session_factory() as session:
        for model in (Event, Detection):
            assert (
                await session.scalar(
                    select(func.count()).select_from(model).where(model.device_id == device_id)
                )
                == rows
            )
        assert await session.scalar(
            select(func.count())
            .select_from(CorrelationCandidate)
            .where(CorrelationCandidate.device_id == device_id)
        ) == (1 if rows == 128 else 0)


async def test_kernel_lookup_is_not_lost_to_large_forward_wall_clock_change(database_client):
    app, client, headers, device_id = database_client
    events = payloads()
    events[0]["timestamp"] = "2020-01-01T00:00:00+00:00"
    events[1]["timestamp"] = "2026-11-03T00:00:00+00:00"
    for event in events:
        response = await client.post(
            "/api/v1/telemetry/events", headers=headers, json={"events": [event]}
        )
        assert response.status_code == 202
    async with app.state.session_factory() as session:
        assert (
            await session.scalar(
                select(func.count())
                .select_from(CorrelationCandidate)
                .where(CorrelationCandidate.device_id == device_id)
            )
            == 1
        )


@pytest.mark.parametrize("change", ["boot", "pid_reuse", "nonleader"])
async def test_distinct_incarnations_and_nonleader_do_not_join(database_client, change):
    app, client, headers, device_id = database_client
    events = payloads()
    if change == "boot":
        events[1]["data"]["boot_id"] = str(uuid4())
    elif change == "pid_reuse":
        events[1]["data"].update(process_start_time_ns=1001, task_start_time_ns=1001)
    else:
        events[1]["data"].update(tid=43, task_start_time_ns=1001)
    response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json={"events": events}
    )
    assert response.status_code == 202
    async with app.state.session_factory() as session:
        assert (
            await session.scalar(
                select(func.count()).select_from(Detection).where(Detection.device_id == device_id)
            )
            == 2
        )
        assert (
            await session.scalar(
                select(func.count())
                .select_from(CorrelationCandidate)
                .where(CorrelationCandidate.device_id == device_id)
            )
            == 0
        )


@pytest.mark.parametrize("reverse", [False, True])
async def test_lookup_uses_credential_entry_not_late_completion(database_client, reverse):
    app, client, headers, device_id = database_client
    events = payloads()
    events[1]["data"]["kernel_event_time_ns"] = 10_000_000_000_000
    for event in events[::-1] if reverse else events:
        response = await client.post(
            "/api/v1/telemetry/events", headers=headers, json={"events": [event]}
        )
        assert response.status_code == 202
    async with app.state.session_factory() as session:
        assert (
            await session.scalar(
                select(func.count())
                .select_from(CorrelationCandidate)
                .where(CorrelationCandidate.device_id == device_id)
            )
            == 1
        )


async def test_failure_keeps_facts_and_unrelated_new_input_does_not_reconcile_history(
    database_client, monkeypatch
):
    app, client, headers, device_id = database_client
    events = payloads()
    original = app.state.correlation_service.correlate

    async def fail(*args, **kwargs):
        raise RuntimeError("private injected detail must not leak")

    monkeypatch.setattr(app.state.correlation_service, "correlate", fail)
    with capture_logs() as logs:
        response = await client.post(
            "/api/v1/telemetry/events", headers=headers, json={"events": events}
        )
    assert response.json() == {"accepted": 2, "duplicates": 0}
    failure = next(entry for entry in logs if entry.get("failure_category") == "RuntimeError")
    assert failure["evidence_committed"] is True
    assert "private injected detail" not in str(logs)
    monkeypatch.setattr(app.state.correlation_service, "correlate", original)
    replay = await client.post("/api/v1/telemetry/events", headers=headers, json={"events": events})
    assert replay.json() == {"accepted": 0, "duplicates": 2}
    unrelated = deepcopy(events[0])
    unrelated["id"] = str(uuid4())
    unrelated["data"]["kernel_event_time_ns"] = 900_000_000_000
    response = await client.post(
        "/api/v1/telemetry/events", headers=headers, json={"events": [unrelated]}
    )
    assert response.status_code == 202
    async with app.state.session_factory() as session:
        for model in (Event, Detection):
            assert (
                await session.scalar(
                    select(func.count()).select_from(model).where(model.device_id == device_id)
                )
                == 3
            )
        assert (
            await session.scalar(
                select(func.count())
                .select_from(CorrelationCandidate)
                .where(CorrelationCandidate.device_id == device_id)
            )
            == 0
        )
