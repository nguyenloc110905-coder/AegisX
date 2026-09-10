from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.decision.policies import (
    ActionDecisionOutcome,
    ActionDecisionPolicy,
    ActionPolicyRegistry,
)
from aegisx_api.decision.services import ActionDecisionService
from aegisx_api.models.incident import ActionDecision, Incident


class MockIsolatePolicy(ActionDecisionPolicy):
    def __init__(self, target_severity: str = "critical") -> None:
        self.policy_id = f"TEST_ISOLATE_{target_severity.upper()}"
        self.policy_version = 1
        self.name = "Test Isolate Policy"
        self.description = "Test only"
        self.target_severity = target_severity

    def evaluate(self, incident: Incident) -> ActionDecisionOutcome | None:
        if incident.severity == self.target_severity:
            return ActionDecisionOutcome(
                policy_id=self.policy_id,
                policy_version=self.policy_version,
                recommended_action="ISOLATE_DEVICE",
                approval_semantics="REQUIRES_OPERATOR",
                reason=f"Severity {self.target_severity} reached",
            )
        return None


class MockAutoPolicy(ActionDecisionPolicy):
    def __init__(self) -> None:
        self.policy_id = "TEST_AUTO"
        self.policy_version = 1
        self.name = "Test Auto Policy"
        self.description = "Test only"

    def evaluate(self, incident: Incident) -> ActionDecisionOutcome | None:
        if incident.risk_score > 90:
            return ActionDecisionOutcome(
                policy_id=self.policy_id,
                policy_version=self.policy_version,
                recommended_action="ISOLATE_DEVICE",
                approval_semantics="AUTO_EXECUTE",
                reason="Risk > 90",
            )
        return None


@pytest.fixture
async def session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as database_session:
        yield database_session
    await engine.dispose()


@pytest.fixture
def empty_registry():
    r = ActionPolicyRegistry()
    return r


@pytest.fixture
def decision_service(empty_registry):
    svc = ActionDecisionService()
    svc._registry = empty_registry
    return svc


def test_registry_rejects_duplicates(empty_registry):
    p1 = MockIsolatePolicy()
    p2 = MockIsolatePolicy()
    empty_registry.register(p1)
    with pytest.raises(ValueError, match="is already registered"):
        empty_registry.register(p2)


@pytest.mark.asyncio
async def test_evaluate_creates_decision(session, decision_service, empty_registry):
    # Setup
    empty_registry.register(MockIsolatePolicy("critical"))
    
    incident = Incident(
        incident_key="test1234" * 8,
        device_id=uuid4(),
        policy_id="PROMOTE_P1",
        policy_version=1,
        grouping_key="group123" * 8,
        title="Test",
        summary="Test",
        status="OPEN",
        disposition="UNDETERMINED",
        severity="critical",
        risk_score=90,
        confidence="high",
        promotion_score_threshold=30,
        promotion_confidence_threshold="medium",
        evidence_window_seconds=3600,
        first_evidence_at=datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
        last_evidence_at=datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
        version=1,
    )
    session.add(incident)
    await session.commit()

    # Evaluate
    await decision_service.evaluate_incident(session, incident.id)
    await session.flush()

    # Verify
    decisions = (await session.scalars(
        select(ActionDecision).where(ActionDecision.incident_id == incident.id)
    )).all()
    assert len(decisions) == 1
    assert decisions[0].recommended_action == "ISOLATE_DEVICE"
    assert decisions[0].approval_semantics == "REQUIRES_OPERATOR"
    assert decisions[0].policy_id == "TEST_ISOLATE_CRITICAL"


@pytest.mark.asyncio
async def test_evaluate_ambiguous_fails_closed(session, decision_service, empty_registry):
    # Setup two policies that both match and return outcomes
    empty_registry.register(MockIsolatePolicy("critical"))
    empty_registry.register(MockAutoPolicy())
    
    incident = Incident(
        incident_key="test1234" * 8,
        device_id=uuid4(),
        policy_id="PROMOTE_P1",
        policy_version=1,
        grouping_key="group123" * 8,
        title="Test",
        summary="Test",
        status="OPEN",
        disposition="UNDETERMINED",
        severity="critical",
        risk_score=95,
        confidence="high",
        promotion_score_threshold=30,
        promotion_confidence_threshold="medium",
        evidence_window_seconds=3600,
        first_evidence_at=datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
        last_evidence_at=datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
        version=1,
    )
    session.add(incident)
    await session.commit()

    # Evaluate
    await decision_service.evaluate_incident(session, incident.id)
    await session.flush()

    # Verify fails closed
    decisions = (await session.scalars(
        select(ActionDecision).where(ActionDecision.incident_id == incident.id)
    )).all()
    assert len(decisions) == 1
    assert decisions[0].recommended_action == "NO_ACTION"
    assert decisions[0].approval_semantics == "REQUIRES_OPERATOR"
    assert decisions[0].policy_id == "SYSTEM_AMBIGUITY_GUARD"


@pytest.mark.asyncio
async def test_evaluate_is_idempotent(session, decision_service, empty_registry):
    empty_registry.register(MockIsolatePolicy("critical"))
    
    incident = Incident(
        incident_key="test1234" * 8,
        device_id=uuid4(),
        policy_id="PROMOTE_P1",
        policy_version=1,
        grouping_key="group123" * 8,
        title="Test",
        summary="Test",
        status="OPEN",
        disposition="UNDETERMINED",
        severity="critical",
        risk_score=90,
        confidence="high",
        promotion_score_threshold=30,
        promotion_confidence_threshold="medium",
        evidence_window_seconds=3600,
        first_evidence_at=datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
        last_evidence_at=datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
        version=1,
    )
    session.add(incident)
    await session.commit()

    # Evaluate twice
    await decision_service.evaluate_incident(session, incident.id)
    await decision_service.evaluate_incident(session, incident.id)
    await session.flush()

    # Should only create one decision for this version
    decisions = (await session.scalars(
        select(ActionDecision).where(ActionDecision.incident_id == incident.id)
    )).all()
    assert len(decisions) == 1


@pytest.mark.asyncio
async def test_evaluate_new_version_appends_decision(session, decision_service, empty_registry):
    empty_registry.register(MockIsolatePolicy("high"))
    
    incident = Incident(
        incident_key="test1234" * 8,
        device_id=uuid4(),
        policy_id="PROMOTE_P1",
        policy_version=1,
        grouping_key="group123" * 8,
        title="Test",
        summary="Test",
        status="OPEN",
        disposition="UNDETERMINED",
        severity="high",
        risk_score=70,
        confidence="high",
        promotion_score_threshold=30,
        promotion_confidence_threshold="medium",
        evidence_window_seconds=3600,
        first_evidence_at=datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
        last_evidence_at=datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
        version=1,
    )
    session.add(incident)
    await session.commit()

    # Initial evaluation
    await decision_service.evaluate_incident(session, incident.id)
    
    # Bump version and evaluate again
    incident.version = 2
    incident.risk_score = 75
    session.add(incident)
    await session.commit()

    await decision_service.evaluate_incident(session, incident.id)
    await session.flush()

    # Should have two decisions, one for version 1 and one for version 2
    decisions = (await session.scalars(
        select(ActionDecision).where(ActionDecision.incident_id == incident.id)
    )).all()
    assert len(decisions) == 2
    versions = {d.incident_version_at_evaluation for d in decisions}
    assert versions == {1, 2}
