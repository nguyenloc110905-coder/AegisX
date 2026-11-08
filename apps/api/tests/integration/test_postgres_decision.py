"""Decision audit behavior on migrated disposable PostgreSQL, never daily evidence."""

import asyncio
import os
import sys
from contextlib import asynccontextmanager
from importlib import import_module
from uuid import uuid4

import pytest
from sqlalchemy import delete, event, func, insert, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from aegisx_api.decision import (
    DecisionEngine,
    DecisionPolicy,
    DecisionPolicyRegistry,
    PolicyRef,
    PolicyThresholds,
    create_default_decision_engine,
)
from aegisx_api.decision.snapshot import EvidenceLimitExceededError, IncidentNotFoundError
from aegisx_api.models.correlation import (
    CorrelationCandidate,
    correlation_candidate_detections,
    correlation_candidate_events,
)
from aegisx_api.models.decision import (
    DecisionEvaluation,
    decision_candidates,
    decision_detections,
    decision_events,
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
from tests.decision.test_snapshot import make_graph
from tests.integration.test_postgres_check_names import migrate

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]
REQUEST = PolicyRef("HUMAN_REVIEW_ONLY", 1)


@pytest.fixture
async def audit_graph():
    url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("AEGISX_TEST_POSTGRES_URL is not configured")
    result = migrate(url, "upgrade", "head")
    assert result.returncode == 0, result.stderr
    engine = create_async_engine(url)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    device_id = None
    try:
        async with factory() as session:
            incident, candidate = await make_graph(session)
            device_id = incident.device_id
            ids = (
                incident.id,
                device_id,
                candidate.events[0].id,
                candidate.detections[0].id,
                candidate.id,
            )
            await session.commit()
        yield engine, factory, ids
    finally:
        try:
            if device_id is not None:
                async with factory.begin() as cleanup:
                    # Exact test-owned IDs; cleanup also works on the initial missing-module RED.
                    exists = await cleanup.scalar(
                        text("SELECT to_regclass('decision_evaluations')")
                    )
                    if exists:
                        owned = select(DecisionEvaluation.id).where(
                            DecisionEvaluation.device_id == device_id
                        )
                        for table in (decision_events, decision_detections, decision_candidates):
                            await cleanup.execute(
                                delete(table).where(table.c.evaluation_id.in_(owned))
                            )
                        await cleanup.execute(
                            delete(DecisionEvaluation).where(
                                DecisionEvaluation.device_id == device_id
                            )
                        )
                    await cleanup.execute(delete(Device).where(Device.id == device_id))
        finally:
            await engine.dispose()


def service(engine):
    module = import_module("aegisx_api.services.decision")
    return module.DecisionService(engine, create_default_decision_engine())


async def authoritative(factory, ids):
    async with factory() as session:
        rows = []
        for model, identity in zip(
            (Incident, Device, Event, Detection, CorrelationCandidate), ids, strict=True
        ):
            rows.append(
                (await session.execute(select(model.__table__).where(model.id == identity))).one()
            )
        for table, column, identity in (
            (incident_events, "incident_id", ids[0]),
            (incident_detections, "incident_id", ids[0]),
            (incident_correlation_candidates, "incident_id", ids[0]),
            (correlation_candidate_events, "candidate_id", ids[4]),
            (correlation_candidate_detections, "candidate_id", ids[4]),
            (IncidentStatusTransition.__table__, "incident_id", ids[0]),
        ):
            rows.append(
                tuple(
                    (
                        await session.execute(
                            select(table)
                            .where(table.c[column] == identity)
                            .order_by(*table.primary_key.columns)
                        )
                    ).all()
                )
            )
        return tuple(rows)


async def count_evaluations(factory, incident_id):
    async with factory() as session:
        return await session.scalar(
            text("SELECT count(*) FROM decision_evaluations WHERE incident_id = :id"),
            {"id": incident_id},
        )


async def test_same_key_returns_immutable_detached_exact_evidence_and_no_authoritative_writes(
    audit_graph,
):
    engine, factory, ids = audit_graph
    before = await authoritative(factory, ids)
    statements = []

    def observe(conn, cursor, sql, parameters, context, many):
        statements.append(sql.lower().lstrip())

    event.listen(engine.sync_engine, "before_cursor_execute", observe)
    try:
        audit = service(engine)
        first = await audit.evaluate(ids[0], REQUEST, "local account diagnostic")
        again = await audit.evaluate(ids[0], REQUEST, "another diagnostic actor")
        stored = await audit.get(first.evaluation_id)
        assert first.evaluation_id == again.evaluation_id
        assert first.reused is False and again.reused is True
        assert first.result == again.result
        assert first.result.outcome == "HUMAN_REVIEW"
        assert first.result.execution_supported is False
        assert stored is not None
        assert stored.event_ids == (ids[2],)
        assert stored.detection_ids == (ids[3],)
        assert stored.candidate_ids == (ids[4],)
        assert len(stored.evidence_refs) == 3
        assert all(len(ref.fact_digest) == 64 for ref in stored.evidence_refs)
        assert stored.actor_context == "local account diagnostic"
        assert stored.assessment_snapshot["risk_score"] == 40
        assert stored.incident_version == 1
        assert stored.policy_snapshot["policy_id"] == "HUMAN_REVIEW_ONLY"
        assert stored.reason_codes == list(first.result.reason_codes)
        assert stored.reasons == list(first.result.reasons)
        assert await audit.get(uuid4()) is None
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", observe)
    assert await count_evaluations(factory, ids[0]) == 1
    assert await authoritative(factory, ids) == before
    assert not any(sql.startswith(("update ", "delete ")) for sql in statements)
    assert not any(
        sql.startswith(f"insert into {table} ")
        for sql in statements
        for table in ("events", "detections", "incidents", "correlation_candidates", "devices")
    )


async def test_concurrent_identical_requests_commit_one_row_and_return_same_uuid(
    audit_graph, monkeypatch
):
    engine, factory, ids = audit_graph
    module = import_module("aegisx_api.services.decision")
    original = module.load_snapshot
    ready, release = 0, asyncio.Event()

    async def barrier(*args, **kwargs):
        nonlocal ready
        result = await original(*args, **kwargs)
        ready += 1
        if ready == 2:
            release.set()
        await asyncio.wait_for(release.wait(), timeout=10)
        return result

    monkeypatch.setattr(module, "load_snapshot", barrier)
    first, other = await asyncio.gather(
        service(engine).evaluate(ids[0], REQUEST, "one"),
        service(engine).evaluate(ids[0], REQUEST, "two"),
    )
    assert first.evaluation_id == other.evaluation_id
    assert sorted((first.reused, other.reused)) == [False, True]
    assert await count_evaluations(factory, ids[0]) == 1


async def test_membership_change_without_incident_version_bump_creates_new_immutable_snapshot(
    audit_graph,
):
    engine, factory, ids = audit_graph
    audit = service(engine)
    first = await audit.evaluate(ids[0], REQUEST, "local")
    original = await audit.get(first.evaluation_id)
    extra = uuid4()
    async with factory.begin() as session:
        await session.execute(
            insert(Event).values(
                id=extra,
                device_id=ids[1],
                schema_version=1,
                timestamp=original.created_at,
                event_type="test",
                source="test",
                severity_hint="low",
                data={"sensitive": "must not be copied"},
                metadata_={},
            )
        )
        await session.execute(insert(incident_events).values(incident_id=ids[0], event_id=extra))
    second = await audit.evaluate(ids[0], REQUEST, "local")
    changed = await audit.get(second.evaluation_id)
    old = await audit.get(first.evaluation_id)
    assert first.evaluation_id != second.evaluation_id
    assert old.incident_version == changed.incident_version == 1
    assert old.input_digest != changed.input_digest
    assert old.event_ids == (ids[2],)
    assert set(changed.event_ids) == {ids[2], extra}
    assert old.assessment_snapshot == original.assessment_snapshot
    assert old.reasons == original.reasons
    assert "sensitive" not in str(changed.assessment_snapshot)


async def test_policy_artifact_change_creates_new_row_without_rewriting_prior_policy_or_reasons(
    audit_graph,
):
    engine, _factory, ids = audit_graph
    audit = service(engine)
    first = await audit.evaluate(ids[0], REQUEST, "local")
    before = await audit.get(first.evaluation_id)
    policy = DecisionPolicy(
        "HUMAN_REVIEW_ONLY", 1, "Changed test artifact", PolicyThresholds(minimum_risk=50)
    )
    module = import_module("aegisx_api.services.decision")
    other = module.DecisionService(engine, DecisionEngine(DecisionPolicyRegistry((policy,))))
    second = await other.evaluate(ids[0], REQUEST, "local")
    after = await other.get(first.evaluation_id)
    changed = await other.get(second.evaluation_id)
    assert first.evaluation_id != second.evaluation_id
    assert after.policy_snapshot == before.policy_snapshot
    assert after.reasons == before.reasons
    assert changed.policy_snapshot["configuration"]["minimum_risk"] == 50
    assert changed.policy_digest != before.policy_digest
    assert changed.registry_digest != before.registry_digest


@pytest.mark.parametrize(
    "changes",
    [
        {"policy_version": None},
        {"policy_snapshot": None},
        {"policy_digest": None},
        {"policy_id": "OTHER"},
        {"unresolved_reason": "UNKNOWN_POLICY"},
        {"outcome": "BLOCKED", "recommended_action": "MANUAL_REVIEW"},
        {"execution_supported": True},
        {"evaluator_version": 0},
        {"requested_policy_version": 0},
        {
            "policy_id": None,
            "policy_version": None,
            "policy_snapshot": None,
            "policy_digest": None,
            "unresolved_reason": None,
            "outcome": "BLOCKED",
            "recommended_action": "NONE",
        },
    ],
)
async def test_database_rejects_inconsistent_policy_pairs_and_executable_outcomes(
    audit_graph, changes
):
    engine, factory, ids = audit_graph
    receipt = await service(engine).evaluate(ids[0], REQUEST, "local")
    model = import_module("aegisx_api.models.decision").DecisionEvaluation
    async with factory() as session:
        row = (
            (
                await session.execute(
                    select(model.__table__).where(model.id == receipt.evaluation_id)
                )
            )
            .mappings()
            .one()
        )
        values = dict(row)
        values.update(id=uuid4(), evaluation_key=uuid4().hex * 2, **changes)
        with pytest.raises(IntegrityError):
            await session.execute(insert(model).values(**values))


async def test_unresolved_policy_cannot_claim_a_nonblocked_outcome_in_database(audit_graph):
    engine, factory, ids = audit_graph
    receipt = await service(engine).evaluate(ids[0], PolicyRef("UNKNOWN", 1), "local")
    model = import_module("aegisx_api.models.decision").DecisionEvaluation
    async with factory() as session:
        row = (
            (
                await session.execute(
                    select(model.__table__).where(model.id == receipt.evaluation_id)
                )
            )
            .mappings()
            .one()
        )
        values = dict(row)
        values.update(id=uuid4(), evaluation_key=uuid4().hex * 2, outcome="NO_SECURITY_ACTION")
        with pytest.raises(IntegrityError):
            await session.execute(insert(model).values(**values))


@pytest.mark.parametrize(
    "state,expected",
    [
        ("BENIGN", "NO_SECURITY_ACTION"),
        ("FALSE_POSITIVE", "NO_SECURITY_ACTION"),
        ("CONFIRMED_THREAT", "HUMAN_REVIEW"),
        ("RESOLVED", "NO_SECURITY_ACTION"),
        ("EMPTY", "BLOCKED"),
        ("UNKNOWN", "BLOCKED"),
    ],
)
async def test_outcomes_and_unresolved_policy_identity_are_stored_honestly(
    audit_graph, state, expected
):
    engine, factory, ids = audit_graph
    async with factory.begin() as session:
        if state == "RESOLVED":
            await session.execute(
                update(Incident)
                .where(Incident.id == ids[0])
                .values(status="RESOLVED", disposition="BENIGN", closed_at=func.now())
            )
        elif state == "EMPTY":
            for table in (incident_events, incident_detections, incident_correlation_candidates):
                await session.execute(delete(table).where(table.c.incident_id == ids[0]))
        elif state != "UNKNOWN":
            await session.execute(
                update(Incident).where(Incident.id == ids[0]).values(disposition=state)
            )
    requested = PolicyRef("UNREGISTERED", 99) if state == "UNKNOWN" else REQUEST
    receipt = await service(engine).evaluate(ids[0], requested, "local")
    stored = await service(engine).get(receipt.evaluation_id)
    assert receipt.result.outcome == stored.outcome == expected
    assert stored.execution_supported is False
    assert stored.recommended_action == ("MANUAL_REVIEW" if expected == "HUMAN_REVIEW" else "NONE")
    if state == "UNKNOWN":
        assert (stored.requested_policy_id, stored.requested_policy_version) == ("UNREGISTERED", 99)
        assert stored.policy_id is stored.policy_version is stored.policy_digest is None
        assert stored.policy_snapshot is None and stored.unresolved_reason == "UNKNOWN_POLICY"
    else:
        assert (stored.policy_id, stored.policy_version) == ("HUMAN_REVIEW_ONLY", 1)
        assert stored.unresolved_reason is None


@pytest.mark.parametrize("failure", ["missing", "limit"])
async def test_missing_or_oversized_incident_creates_no_evaluation(audit_graph, failure):
    engine, factory, ids = audit_graph
    if failure == "limit":
        async with factory.begin() as session:
            now = await session.scalar(
                select(Incident.first_evidence_at).where(Incident.id == ids[0])
            )
            rows = [
                dict(
                    id=uuid4(),
                    device_id=ids[1],
                    schema_version=1,
                    timestamp=now,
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
                [dict(incident_id=ids[0], event_id=row["id"]) for row in rows],
            )
    before = await authoritative(factory, ids)
    with pytest.raises(
        IncidentNotFoundError if failure == "missing" else EvidenceLimitExceededError
    ):
        await service(engine).evaluate(
            uuid4() if failure == "missing" else ids[0], REQUEST, "local"
        )
    assert await count_evaluations(factory, ids[0]) == 0
    assert await authoritative(factory, ids) == before


@pytest.mark.parametrize(
    "target", ["incident", "device", "event", "detection", "candidate", "evaluation"]
)
async def test_referenced_audit_and_authoritative_evidence_deletions_are_restricted(
    audit_graph, target
):
    engine, factory, ids = audit_graph
    receipt = await service(engine).evaluate(ids[0], REQUEST, "local")
    table, identity = dict(
        zip(
            ("incident", "device", "event", "detection", "candidate", "evaluation"),
            zip(
                (
                    Incident.__table__,
                    Device.__table__,
                    Event.__table__,
                    Detection.__table__,
                    CorrelationCandidate.__table__,
                    DecisionEvaluation.__table__,
                ),
                (*ids, receipt.evaluation_id),
                strict=True,
            ),
            strict=True,
        )
    )[target]
    async with factory() as session:
        with pytest.raises(IntegrityError):
            await session.execute(delete(table).where(table.c.id == identity))
        await session.rollback()
    assert await service(engine).get(receipt.evaluation_id) is not None


@pytest.mark.parametrize("stage", ["policy", "insert", "commit", "after_commit"])
async def test_evaluation_failures_preserve_committed_evidence_and_never_report_success(
    audit_graph, monkeypatch, stage
):
    engine, factory, ids = audit_graph
    module = import_module("aegisx_api.services.decision")
    before = await authoritative(factory, ids)
    listeners = []
    if stage == "policy":

        def fail(*args, **kwargs):
            raise ValueError("policy evaluation failed")

        monkeypatch.setattr(type(create_default_decision_engine()), "evaluate", fail)
        expected = ValueError
    elif stage == "insert":

        def fail(conn, cursor, sql, parameters, context, many):
            if sql.lower().startswith("insert into decision_evaluations"):
                raise DBAPIError(sql, {}, Exception("private database detail"), False)

        event.listen(engine.sync_engine, "before_cursor_execute", fail)
        listeners.append(("before_cursor_execute", fail))
        expected = module.DecisionPersistenceError
    else:
        original = AsyncSession.commit

        async def fail(session):
            if stage == "after_commit":
                await original(session)
            raise DBAPIError("COMMIT", {}, Exception("private database detail"), False)

        monkeypatch.setattr(AsyncSession, "commit", fail)
        expected = module.DecisionPersistenceError
    try:
        with pytest.raises(expected) as error:
            await service(engine).evaluate(ids[0], REQUEST, "local")
        assert "private database detail" not in str(error.value)
    finally:
        for name, listener in listeners:
            event.remove(engine.sync_engine, name, listener)
    assert await authoritative(factory, ids) == before
    assert await count_evaluations(factory, ids[0]) == (1 if stage == "after_commit" else 0)
    if stage == "after_commit":
        monkeypatch.setattr(AsyncSession, "commit", original)
        receipt = await service(engine).evaluate(ids[0], REQUEST, "local")
        assert receipt.reused is True
        assert await count_evaluations(factory, ids[0]) == 1


@asynccontextmanager
async def database_failure(engine, device_id, failures, sqlstate, constraint="other_constraint"):
    """Exact-device fault injection; cleanup covers setup and ambiguous setup COMMIT too."""
    name = "test_decision_" + uuid4().hex
    try:
        async with engine.begin() as connection:
            await connection.execute(text(f"CREATE SEQUENCE {name}"))
            await connection.execute(
                text(f"""CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN IF NEW.device_id = '{device_id}'::uuid
                    AND nextval('{name}') <= {failures} THEN
                    RAISE EXCEPTION 'test failure'
                        USING ERRCODE = '{sqlstate}', CONSTRAINT = '{constraint}';
                END IF; RETURN NEW; END $$""")
            )
            await connection.execute(
                text(
                    f"CREATE TRIGGER {name} BEFORE INSERT ON decision_evaluations "
                    f"FOR EACH ROW EXECUTE FUNCTION {name}()"
                )
            )
        yield name
    finally:
        async with engine.begin() as connection:
            await connection.execute(text(f"DROP TRIGGER IF EXISTS {name} ON decision_evaluations"))
            await connection.execute(text(f"DROP FUNCTION IF EXISTS {name}()"))
            await connection.execute(text(f"DROP SEQUENCE IF EXISTS {name}"))


@pytest.mark.parametrize(
    "failures,sqlstate,constraint,attempts,success",
    [
        (2, "40001", "other_constraint", 3, True),
        (3, "40001", "other_constraint", 3, False),
        (3, "23514", "other_constraint", 1, False),
        (3, "23505", "other_constraint", 1, False),
        (3, "23505", "uq_decision_evaluations_evaluation_key", 3, False),
    ],
)
async def test_real_postgres_failures_have_a_bounded_whole_transaction_retry_budget(
    audit_graph, monkeypatch, failures, sqlstate, constraint, attempts, success
):
    engine, factory, ids = audit_graph
    module = import_module("aegisx_api.services.decision")
    before = await authoritative(factory, ids)
    transactions = []
    original_load = module.load_snapshot

    async def observed_load(session, incident_id):
        transactions.append(
            (
                await session.scalar(text("SELECT txid_current()")),
                await session.scalar(text("SHOW transaction_isolation")),
            )
        )
        return await original_load(session, incident_id)

    monkeypatch.setattr(module, "load_snapshot", observed_load)
    async with database_failure(engine, ids[1], failures, sqlstate, constraint) as name:
        if success:
            receipt = await service(engine).evaluate(ids[0], REQUEST, "local")
            assert receipt.reused is False
        else:
            expected = (
                module.DecisionRetryExhaustedError
                if sqlstate == "40001" or constraint == "uq_decision_evaluations_evaluation_key"
                else module.DecisionPersistenceError
            )
            with pytest.raises(expected):
                await service(engine).evaluate(ids[0], REQUEST, "local")
        async with engine.connect() as connection:
            assert (
                await connection.scalar(
                    text(f"SELECT last_value FROM {name}")  # noqa: S608 -- generated test UUID identifier
                )
                == attempts
            )
        assert len(transactions) == len({identity for identity, _ in transactions}) == attempts
        assert {isolation for _, isolation in transactions} == {"repeatable read"}
        assert await count_evaluations(factory, ids[0]) == int(success)
        assert await authoritative(factory, ids) == before


async def test_get_bounds_evidence_projection_even_if_external_writer_breaks_service_limit(
    audit_graph,
):
    engine, factory, ids = audit_graph
    audit = service(engine)
    receipt = await audit.evaluate(ids[0], REQUEST, "local")
    stored = await audit.get(receipt.evaluation_id)
    async with factory.begin() as session:
        rows = [
            dict(
                id=uuid4(),
                device_id=ids[1],
                schema_version=1,
                timestamp=stored.created_at,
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
            insert(decision_events),
            [
                dict(evaluation_id=receipt.evaluation_id, event_id=row["id"], fact_digest="a" * 64)
                for row in rows
            ],
        )
    with pytest.raises(EvidenceLimitExceededError):
        await audit.get(receipt.evaluation_id)


@pytest.mark.parametrize("failure", ["consumer", "setup_commit"])
async def test_committed_audit_fixture_cleans_exact_owned_rows_on_failure(monkeypatch, failure):
    url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if not url:
        pytest.skip("AEGISX_TEST_POSTGRES_URL is not configured")
    original_make = make_graph
    owned = []

    async def tracked_graph(session):
        graph = await original_make(session)
        owned.append(graph[0].device_id)
        return graph

    monkeypatch.setattr(sys.modules[__name__], "make_graph", tracked_graph)
    original_commit = AsyncSession.commit
    if failure == "setup_commit":

        async def ambiguous_commit(session):
            await original_commit(session)
            raise RuntimeError("fixture setup commit failure")

        monkeypatch.setattr(AsyncSession, "commit", ambiguous_commit)
    fixture = audit_graph.__wrapped__()
    try:
        if failure == "setup_commit":
            with pytest.raises(RuntimeError, match="fixture setup commit failure"):
                await anext(fixture)
        else:
            engine, _factory, ids = await anext(fixture)
            await service(engine).evaluate(ids[0], REQUEST, "local")
            with pytest.raises(RuntimeError, match="fixture consumer failure"):
                await fixture.athrow(RuntimeError("fixture consumer failure"))
    finally:
        await fixture.aclose()
    check = create_async_engine(url)
    try:
        async with check.connect() as connection:
            assert len(owned) == 1
            assert (
                await connection.scalar(
                    select(func.count()).select_from(Device).where(Device.id == owned[0])
                )
                == 0
            )
            assert (
                await connection.scalar(
                    select(func.count())
                    .select_from(DecisionEvaluation)
                    .where(DecisionEvaluation.device_id == owned[0])
                )
                == 0
            )
    finally:
        await check.dispose()


async def test_migration_roundtrip_preserves_exact_6a_graph_with_no_decision_data(audit_graph):
    engine, factory, ids = audit_graph
    before = await authoritative(factory, ids)
    await engine.dispose()
    url = os.environ["AEGISX_TEST_POSTGRES_URL"]
    for direction, revision in (
        ("downgrade", "0008_realtime_check_names"),
        ("upgrade", "0009_decision_foundation"),
        ("downgrade", "0008_realtime_check_names"),
        ("upgrade", "0009_decision_foundation"),
    ):
        result = migrate(url, direction, revision)
        assert result.returncode == 0, result.stderr
        assert await authoritative(factory, ids) == before
    assert migrate(url, "check").returncode == 0
