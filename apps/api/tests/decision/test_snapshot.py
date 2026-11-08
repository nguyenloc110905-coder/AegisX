"""Snapshot boundaries and canonical identity using real 6A model fixtures."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
from importlib import import_module
from uuid import uuid4

import pytest
from sqlalchemy import delete, event, insert, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.decision import (
    DecisionPolicy,
    DecisionPolicyRegistry,
    DecisionSnapshot,
    PolicyRef,
    PolicyThresholds,
    create_default_decision_engine,
)
from aegisx_api.models.correlation import (
    CorrelationCandidate,
    correlation_candidate_detections,
    correlation_candidate_events,
)
from aegisx_api.models.detection import Detection
from aegisx_api.models.event import Event
from aegisx_api.models.incident import Incident, incident_events
from tests.integration.test_postgres_incident_full import _make_candidate, _make_device


def snapshot_module():
    return import_module("aegisx_api.decision.snapshot")


async def make_graph(session):
    """Existing 6A test-only evidence builders; no production promotion registration."""
    device = await _make_device(session)
    candidate = await _make_candidate(session, device, start=datetime(2026, 1, 1, tzinfo=UTC))
    incident = Incident(
        incident_key=uuid4().hex * 2,
        device_id=device.id,
        policy_id="TEST_ELIGIBLE",
        policy_version=1,
        grouping_key=uuid4().hex * 2,
        title="Test only",
        summary="Do not copy this into evaluation",
        status="OPEN",
        disposition="UNDETERMINED",
        severity="medium",
        risk_score=40,
        confidence="high",
        promotion_score_threshold=30,
        promotion_confidence_threshold="medium",
        evidence_window_seconds=3600,
        first_evidence_at=candidate.start_timestamp,
        last_evidence_at=candidate.end_timestamp,
        candidates=[candidate],
        events=list(candidate.events),
        detections=list(candidate.detections),
    )
    session.add(incident)
    await session.flush()
    return incident, candidate


@pytest.fixture
async def graph():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        incident, candidate = await make_graph(session)
        yield session, incident, candidate
    await engine.dispose()


@pytest.mark.asyncio
async def test_snapshot_reads_current_assessment_and_exact_evidence_without_raw_payload(graph):
    session, incident, candidate = graph
    # A Core update deliberately leaves an old ORM instance in the identity map.
    await session.execute(
        update(Incident).where(Incident.id == incident.id).values(risk_score=55),
        execution_options={"synchronize_session": False},
    )
    statements = []

    def listener(conn, cursor, sql, parameters, context, many):
        statements.append(sql)

    event.listen(session.bind.sync_engine, "before_cursor_execute", listener)
    try:
        snapshot = await snapshot_module().load_snapshot(session, incident.id)
    finally:
        event.remove(session.bind.sync_engine, "before_cursor_execute", listener)
    assert snapshot.assessment.risk_score == 55
    assert snapshot.assessment.incident_id == incident.id
    assert {(ref.kind, ref.id) for ref in snapshot.evidence} == {
        ("EVENT", candidate.events[0].id),
        ("DETECTION", candidate.detections[0].id),
        ("CANDIDATE", candidate.id),
    }
    assert all(len(ref.fact_digest) == 64 for ref in snapshot.evidence)
    assert not any("events.data" in sql or "events.metadata" in sql for sql in statements)
    assert session.in_transaction()  # loader must not commit/replace caller transaction


@pytest.mark.asyncio
async def test_missing_incident_has_a_distinct_bounded_error(graph):
    session, _, _ = graph
    module = snapshot_module()
    with pytest.raises(module.IncidentNotFoundError):
        await module.load_snapshot(session, uuid4())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "broken",
    [
        "event_device",
        "detection_device",
        "candidate_device",
        "source_missing",
        "source_outside",
        "candidate_event",
        "candidate_detection",
        "empty_candidate",
        "detection_evidence_missing",
        "detection_evidence_invalid",
        "detection_evidence_scalar",
    ],
)
async def test_invalid_evidence_graph_is_rejected_without_a_partial_snapshot(graph, broken):
    session, incident, candidate = graph
    detection = candidate.detections[0]
    if broken.endswith("_device"):
        model = {
            "event_device": Event,
            "detection_device": Detection,
            "candidate_device": CorrelationCandidate,
        }[broken]
        await session.execute(update(model).values(device_id=uuid4()))
    elif broken == "source_missing":
        await session.execute(update(Detection).values(source_event_id=uuid4()))
    elif broken == "source_outside":
        await session.execute(
            delete(incident_events).where(incident_events.c.incident_id == incident.id)
        )
    elif broken.startswith("candidate_"):
        table, field = (
            (correlation_candidate_events, "event_id")
            if broken == "candidate_event"
            else (correlation_candidate_detections, "detection_id")
        )
        await session.execute(insert(table).values(candidate_id=candidate.id, **{field: uuid4()}))
    elif broken == "empty_candidate":
        await session.execute(delete(correlation_candidate_detections))
    else:
        value = {
            "detection_evidence_missing": [str(uuid4())],
            "detection_evidence_invalid": ["not-a-uuid"],
            "detection_evidence_scalar": "secret",
        }[broken]
        await session.execute(
            update(Detection).where(Detection.id == detection.id).values(evidence_event_ids=value)
        )
    module = snapshot_module()
    with pytest.raises(module.InvalidEvidenceGraphError) as caught:
        await module.load_snapshot(session, incident.id)
    assert "secret" not in str(caught.value)


@pytest.mark.asyncio
async def test_total_reference_limit_is_combined_and_rejects_before_fact_queries(graph):
    session, incident, _ = graph
    rows = [
        dict(
            id=uuid4(),
            device_id=incident.device_id,
            schema_version=1,
            timestamp=incident.first_evidence_at,
            event_type="test",
            source="test",
            severity_hint="low",
            data={"secret": "unused"},
            metadata_={},
        )
        for _ in range(997)
    ]
    await session.execute(insert(Event), rows)
    await session.execute(
        insert(incident_events), [dict(incident_id=incident.id, event_id=row["id"]) for row in rows]
    )
    module = snapshot_module()
    assert len((await module.load_snapshot(session, incident.id)).evidence) == 1000
    await session.execute(insert(incident_events).values(incident_id=incident.id, event_id=uuid4()))
    statements = []

    def listener(conn, cursor, sql, parameters, context, many):
        statements.append(sql)

    event.listen(session.bind.sync_engine, "before_cursor_execute", listener)
    try:
        with pytest.raises(module.EvidenceLimitExceededError):
            await module.load_snapshot(session, incident.id)
    finally:
        event.remove(session.bind.sync_engine, "before_cursor_execute", listener)
    assert any("LIMIT" in sql for sql in statements)
    assert not any("events.timestamp" in sql or "detections.rule_id" in sql for sql in statements)


@pytest.mark.asyncio
async def test_detection_json_size_is_guarded_before_materializing_evidence_ids(graph):
    session, incident, candidate = graph
    await session.execute(
        update(Detection).values(evidence_event_ids=[str(candidate.events[0].id)] * 1001)
    )
    statements = []

    def listener(conn, cursor, sql, parameters, context, many):
        statements.append(sql)

    event.listen(session.bind.sync_engine, "before_cursor_execute", listener)
    module = snapshot_module()
    try:
        with pytest.raises(module.EvidenceLimitExceededError):
            await module.load_snapshot(session, incident.id)
    finally:
        event.remove(session.bind.sync_engine, "before_cursor_execute", listener)
    assert not any("SELECT detections.evidence_event_ids" in sql for sql in statements)


@pytest.mark.asyncio
@pytest.mark.parametrize("limit", [0, -1, 1001, True, 1.5])
async def test_invalid_requested_limit_is_rejected(graph, limit):
    session, incident, _ = graph
    with pytest.raises(ValueError):
        await snapshot_module().load_snapshot(session, incident.id, max_references=limit)


@pytest.mark.asyncio
async def test_membership_and_facts_change_identity_without_incident_version(graph):
    session, incident, _ = graph
    module = snapshot_module()
    engine = create_default_decision_engine()
    resolution = engine.registry.resolve(PolicyRef("HUMAN_REVIEW_ONLY", 1))
    before = await module.load_snapshot(session, incident.id)
    digest = module.input_digest(before, resolution, engine.registry.digest)
    await session.execute(update(Detection).values(score_contribution=41))
    changed = await module.load_snapshot(session, incident.id)
    assert before.assessment == changed.assessment
    assert digest != module.input_digest(changed, resolution, engine.registry.digest)
    await session.execute(update(Detection).values(score_contribution=40))
    await session.execute(delete(correlation_candidate_events))
    with pytest.raises(module.InvalidEvidenceGraphError):
        await module.load_snapshot(session, incident.id)
    # Membership removal while retaining a valid graph: remove the candidate itself.
    from aegisx_api.models.incident import incident_correlation_candidates

    await session.execute(delete(incident_correlation_candidates))
    membership = await module.load_snapshot(session, incident.id)
    assert before.assessment == membership.assessment
    assert digest != module.input_digest(membership, resolution, engine.registry.digest)


@pytest.mark.asyncio
async def test_canonical_identity_ignores_order_timezone_wall_clock_and_unused_payload(graph):
    session, incident, _ = graph
    module = snapshot_module()
    registry = create_default_decision_engine().registry
    resolution = registry.resolve(PolicyRef("HUMAN_REVIEW_ONLY", 1))
    original = await module.load_snapshot(session, incident.id)
    digest = module.input_digest(original, resolution, registry.digest)
    shifted = replace(
        original.assessment,
        first_evidence_at=original.assessment.first_evidence_at.astimezone(
            timezone(timedelta(hours=7))
        ),
        last_evidence_at=original.assessment.last_evidence_at.astimezone(
            timezone(timedelta(hours=7))
        ),
    )
    reordered = DecisionSnapshot(shifted, tuple(reversed(original.evidence)))
    assert module.input_digest(reordered, resolution, registry.digest) == digest
    await session.execute(
        update(Event).values(data={"secret": "changed"}, metadata_={"token": "changed"})
    )
    assert (
        module.input_digest(
            await module.load_snapshot(session, incident.id), resolution, registry.digest
        )
        == digest
    )
    assert len(digest) == 64 and int(digest, 16) >= 0
    assert module.evaluation_key(digest) == module.evaluation_key(digest)
    assert module.evaluation_key(digest, evaluator_version=2) != module.evaluation_key(digest)


@pytest.mark.asyncio
async def test_assessment_policy_config_registry_and_selection_participate_in_identity(graph):
    session, incident, _ = graph
    module = snapshot_module()
    snapshot = await module.load_snapshot(session, incident.id)
    registry = create_default_decision_engine().registry
    resolution = registry.resolve(PolicyRef("HUMAN_REVIEW_ONLY", 1))
    base = module.input_digest(snapshot, resolution, registry.digest)
    assert base != module.input_digest(
        replace(snapshot, assessment=replace(snapshot.assessment, risk_score=42)),
        resolution,
        registry.digest,
    )
    for policy in [
        DecisionPolicy("HUMAN_REVIEW_ONLY", 2, "v2"),
        DecisionPolicy("HUMAN_REVIEW_ONLY", 1, "Changed description"),
        DecisionPolicy("HUMAN_REVIEW_ONLY", 1, "Changed config", PolicyThresholds(minimum_risk=10)),
    ]:
        other = DecisionPolicyRegistry((policy,))
        assert base != module.input_digest(snapshot, other.resolve(policy.ref), other.digest)
    assert base != module.input_digest(
        snapshot, registry.resolve(PolicyRef("UNKNOWN", 1)), registry.digest
    )
    assert base != module.input_digest(snapshot, resolution, "f" * 64)


@pytest.mark.parametrize("bad", ["", "secret", "A" * 64])
def test_identity_functions_reject_invalid_digest_inputs(bad):
    module = snapshot_module()
    with pytest.raises(ValueError):
        module.evaluation_key(bad)


@pytest.mark.parametrize("version", [0, -1, True, 1.5])
def test_evaluator_version_must_be_a_positive_integer(version):
    with pytest.raises(ValueError):
        snapshot_module().evaluation_key("a" * 64, evaluator_version=version)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "model,changes",
    [
        (Event, {"event_type": "changed"}),
        (Event, {"process_id": 42, "process_boot_id": uuid4(), "process_start_time_ns": 123}),
        (Detection, {"rule_id": "CHANGED_RULE"}),
        (CorrelationCandidate, {"strategy_id": "CHANGED_STRATEGY"}),
        (CorrelationCandidate, {"aggregate_score": 42}),
    ],
)
async def test_each_evidence_kind_projects_immutable_fact_changes(graph, model, changes):
    session, incident, _ = graph
    module = snapshot_module()
    registry = create_default_decision_engine().registry
    resolution = registry.resolve(PolicyRef("HUMAN_REVIEW_ONLY", 1))
    initial = await module.load_snapshot(session, incident.id)
    await session.execute(update(model).values(**changes))
    changed = await module.load_snapshot(session, incident.id)
    assert changed.assessment == initial.assessment
    assert module.input_digest(initial, resolution, registry.digest) != module.input_digest(
        changed, resolution, registry.digest
    )
