import os
import sys
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import event as sqlalchemy_event
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.models.incident import (
    Incident,
    incident_correlation_candidates,
    incident_detections,
    incident_events,
)
from aegisx_api.operator.repository import OperatorRepository


def _event(*, event_id: UUID, device_id: UUID, timestamp: datetime) -> Event:
    return Event(
        id=event_id,
        device_id=device_id,
        schema_version=1,
        timestamp=timestamp,
        event_type="process.started",
        source="postgres_console_test",
        severity_hint="normal",
        data={"must_not": "reach console reads"},
        metadata_={"must_not": "reach console reads"},
        process_id=42,
        parent_process_id=1,
        executable="/usr/bin/python",
    )


def _detection(
    *,
    detection_id: UUID,
    event_id: UUID,
    device_id: UUID,
    timestamp: datetime,
    rule_id: str = "POSTGRES_BOUNDARY_RULE",
    severity: str = "low",
    score: int = 5,
) -> tuple[Event, Detection]:
    return (
        _event(event_id=event_id, device_id=device_id, timestamp=timestamp),
        Detection(
            id=detection_id,
            device_id=device_id,
            source_event_id=event_id,
            rule_id=rule_id,
            timestamp=timestamp,
            severity=severity,
            score_contribution=score,
            reason="PostgreSQL console query verification.",
            evidence_event_ids=[str(event_id)],
        ),
    )


def _candidate(
    *, candidate_id: UUID, device_id: UUID, timestamp: datetime, key_digit: str
) -> CorrelationCandidate:
    return CorrelationCandidate(
        id=candidate_id,
        correlation_key=key_digit * 64,
        device_id=device_id,
        strategy_id="POSTGRES_CONSOLE_STRATEGY",
        start_timestamp=timestamp,
        end_timestamp=timestamp,
        confidence="low",
        aggregate_score=5,
        reason="PostgreSQL console association verification.",
    )


def _incident(
    *,
    incident_id: UUID,
    device_id: UUID,
    title: str,
    severity: str,
    risk_score: int,
    last_evidence_at: datetime,
    status: str = "OPEN",
) -> Incident:
    resolved = status == "RESOLVED"
    return Incident(
        id=incident_id,
        incident_key=incident_id.hex * 2,
        device_id=device_id,
        policy_id="POSTGRES_CONSOLE_POLICY",
        policy_version=1,
        grouping_key="f" * 64,
        title=title,
        summary="PostgreSQL console query verification.",
        status=status,
        disposition="BENIGN" if resolved else "UNDETERMINED",
        severity=severity,
        risk_score=risk_score,
        confidence="high",
        promotion_score_threshold=30,
        promotion_confidence_threshold="medium",
        evidence_window_seconds=3600,
        first_evidence_at=last_evidence_at - timedelta(minutes=5),
        last_evidence_at=last_evidence_at,
        closed_at=last_evidence_at if resolved else None,
    )


async def _row_counts(
    session_factory: async_sessionmaker,
) -> tuple[int, ...]:
    async with session_factory() as session:
        counts = []
        for table in (
            Device,
            Event,
            Detection,
            CorrelationCandidate,
            Incident,
            incident_correlation_candidates,
            incident_detections,
            incident_events,
        ):
            count = await session.scalar(select(func.count()).select_from(table))
            counts.append(int(count or 0))
    return tuple(counts)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_console_queries_on_migrated_postgresql_are_exact_and_read_only() -> None:
    database_url = os.getenv("AEGISX_TEST_POSTGRES_URL")
    if database_url is None:
        pytest.skip("AEGISX_TEST_POSTGRES_URL is not configured")
    assert database_url.startswith("postgresql+asyncpg://")

    evaluation_time = datetime(2026, 9, 13, 12, 0, tzinfo=UTC)
    cutoff = evaluation_time - timedelta(hours=24)
    primary_device_id = UUID("81000000-0000-0000-0000-000000000001")
    other_device_id = UUID("81000000-0000-0000-0000-000000000002")
    external_suffix = uuid4()

    cutoff_detection_id = UUID("82000000-0000-0000-0000-000000000001")
    inside_detection_id = UUID("82000000-0000-0000-0000-000000000002")
    before_detection_id = UUID("82000000-0000-0000-0000-000000000003")
    after_detection_id = UUID("82000000-0000-0000-0000-000000000004")
    cross_device_detection_id = UUID("82000000-0000-0000-0000-000000000005")
    informational_detection_id = UUID("82000000-0000-0000-0000-000000000006")

    critical_id = UUID("83000000-0000-0000-0000-000000000001")
    high_risk_id = UUID("83000000-0000-0000-0000-000000000002")
    high_newer_id = UUID("83000000-0000-0000-0000-000000000003")
    high_tie_first_id = UUID("83000000-0000-0000-0000-000000000004")
    high_tie_second_id = UUID("83000000-0000-0000-0000-000000000005")
    medium_id = UUID("83000000-0000-0000-0000-000000000006")
    low_id = UUID("83000000-0000-0000-0000-000000000007")
    informational_id = UUID("83000000-0000-0000-0000-000000000008")
    resolved_id = UUID("83000000-0000-0000-0000-000000000009")

    linked_candidate_first_id = UUID("84000000-0000-0000-0000-000000000001")
    linked_candidate_second_id = UUID("84000000-0000-0000-0000-000000000002")
    unrelated_candidate_id = UUID("84000000-0000-0000-0000-000000000003")
    linked_event_first_id = UUID("85000000-0000-0000-0000-000000000001")
    linked_event_second_id = UUID("85000000-0000-0000-0000-000000000002")
    unrelated_event_id = UUID("85000000-0000-0000-0000-000000000003")
    linked_detection_first_id = UUID("86000000-0000-0000-0000-000000000001")
    linked_detection_second_id = UUID("86000000-0000-0000-0000-000000000002")
    unrelated_detection_id = UUID("86000000-0000-0000-0000-000000000003")
    evidence_time = cutoff - timedelta(hours=1)

    engine = create_async_engine(database_url, pool_pre_ping=True)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    repository = OperatorRepository(
        session_factory,
        engine=engine,
        now=lambda: evaluation_time,
    )

    try:
        async with session_factory() as session:
            session.add_all(
                [
                    Device(
                        id=primary_device_id,
                        external_id=f"postgres-console-primary-{external_suffix}",
                        name="PostgreSQL primary console device",
                        os="Linux",
                        os_version="test",
                        kernel="test",
                        architecture="x86_64",
                        token_digest=uuid4().hex * 2,
                        is_active=True,
                        last_seen_at=evaluation_time,
                    ),
                    Device(
                        id=other_device_id,
                        external_id=f"postgres-console-other-{external_suffix}",
                        name="PostgreSQL cross-device control",
                        os="Linux",
                        os_version="test",
                        kernel="test",
                        architecture="x86_64",
                        token_digest=uuid4().hex * 2,
                        is_active=True,
                        last_seen_at=cutoff,
                    ),
                ]
            )

            detection_pairs = (
                _detection(
                    detection_id=cutoff_detection_id,
                    event_id=UUID("82000000-0000-0000-0001-000000000001"),
                    device_id=primary_device_id,
                    timestamp=cutoff,
                ),
                _detection(
                    detection_id=inside_detection_id,
                    event_id=UUID("82000000-0000-0000-0001-000000000002"),
                    device_id=primary_device_id,
                    timestamp=evaluation_time - timedelta(hours=1),
                ),
                _detection(
                    detection_id=before_detection_id,
                    event_id=UUID("82000000-0000-0000-0001-000000000003"),
                    device_id=primary_device_id,
                    timestamp=cutoff - timedelta(microseconds=1),
                ),
                _detection(
                    detection_id=after_detection_id,
                    event_id=UUID("82000000-0000-0000-0001-000000000004"),
                    device_id=primary_device_id,
                    timestamp=evaluation_time + timedelta(microseconds=1),
                ),
                _detection(
                    detection_id=cross_device_detection_id,
                    event_id=UUID("82000000-0000-0000-0001-000000000005"),
                    device_id=other_device_id,
                    timestamp=evaluation_time,
                ),
                _detection(
                    detection_id=informational_detection_id,
                    event_id=UUID("82000000-0000-0000-0001-000000000006"),
                    device_id=primary_device_id,
                    timestamp=evaluation_time,
                    rule_id="POSTGRES_INFORMATIONAL_RULE",
                    severity="informational",
                    score=0,
                ),
            )
            for event_row, detection in detection_pairs:
                session.add_all((event_row, detection))

            incident_rows = [
                _incident(
                    incident_id=critical_id,
                    device_id=primary_device_id,
                    title="Critical severity wins",
                    severity="critical",
                    risk_score=1,
                    last_evidence_at=evaluation_time - timedelta(hours=2),
                ),
                _incident(
                    incident_id=high_risk_id,
                    device_id=primary_device_id,
                    title="Higher risk wins",
                    severity="high",
                    risk_score=90,
                    last_evidence_at=evaluation_time - timedelta(hours=1),
                ),
                _incident(
                    incident_id=high_newer_id,
                    device_id=primary_device_id,
                    title="Newer evidence wins",
                    severity="high",
                    risk_score=80,
                    last_evidence_at=evaluation_time - timedelta(minutes=1),
                ),
                _incident(
                    incident_id=high_tie_first_id,
                    device_id=primary_device_id,
                    title="Lower UUID wins exact tie",
                    severity="high",
                    risk_score=80,
                    last_evidence_at=evidence_time,
                ),
                _incident(
                    incident_id=high_tie_second_id,
                    device_id=primary_device_id,
                    title="Higher UUID loses exact tie",
                    severity="high",
                    risk_score=80,
                    last_evidence_at=evidence_time,
                ),
                _incident(
                    incident_id=medium_id,
                    device_id=primary_device_id,
                    title="Medium active incident",
                    severity="medium",
                    risk_score=100,
                    last_evidence_at=evaluation_time,
                ),
                _incident(
                    incident_id=low_id,
                    device_id=primary_device_id,
                    title="Low active incident",
                    severity="low",
                    risk_score=100,
                    last_evidence_at=evaluation_time,
                ),
                _incident(
                    incident_id=informational_id,
                    device_id=primary_device_id,
                    title="Informational active incident",
                    severity="informational",
                    risk_score=100,
                    last_evidence_at=evaluation_time,
                ),
                _incident(
                    incident_id=resolved_id,
                    device_id=primary_device_id,
                    title="Resolved critical control",
                    severity="critical",
                    risk_score=100,
                    last_evidence_at=evaluation_time,
                    status="RESOLVED",
                ),
            ]

            linked_candidates = [
                _candidate(
                    candidate_id=linked_candidate_first_id,
                    device_id=primary_device_id,
                    timestamp=evidence_time,
                    key_digit="1",
                ),
                _candidate(
                    candidate_id=linked_candidate_second_id,
                    device_id=primary_device_id,
                    timestamp=evidence_time,
                    key_digit="2",
                ),
            ]
            unrelated_candidate = _candidate(
                candidate_id=unrelated_candidate_id,
                device_id=other_device_id,
                timestamp=evidence_time,
                key_digit="3",
            )
            linked_event_rows = [
                _event(
                    event_id=linked_event_first_id,
                    device_id=primary_device_id,
                    timestamp=evidence_time,
                ),
                _event(
                    event_id=linked_event_second_id,
                    device_id=primary_device_id,
                    timestamp=evidence_time,
                ),
            ]
            unrelated_event = _event(
                event_id=unrelated_event_id,
                device_id=other_device_id,
                timestamp=evidence_time,
            )
            linked_detection_rows = [
                Detection(
                    id=linked_detection_first_id,
                    device_id=primary_device_id,
                    source_event_id=linked_event_first_id,
                    rule_id="POSTGRES_EVIDENCE_RULE",
                    timestamp=evidence_time,
                    severity="medium",
                    score_contribution=20,
                    reason="First linked Detection.",
                    evidence_event_ids=[str(linked_event_first_id)],
                ),
                Detection(
                    id=linked_detection_second_id,
                    device_id=primary_device_id,
                    source_event_id=linked_event_second_id,
                    rule_id="POSTGRES_EVIDENCE_RULE",
                    timestamp=evidence_time,
                    severity="medium",
                    score_contribution=20,
                    reason="Second linked Detection.",
                    evidence_event_ids=[str(linked_event_second_id)],
                ),
            ]
            unrelated_detection = Detection(
                id=unrelated_detection_id,
                device_id=other_device_id,
                source_event_id=unrelated_event_id,
                rule_id="POSTGRES_EVIDENCE_RULE",
                timestamp=evidence_time,
                severity="medium",
                score_contribution=20,
                reason="Unrelated Detection.",
                evidence_event_ids=[str(unrelated_event_id)],
            )

            evidence_incident = incident_rows[5]
            evidence_incident.candidates.extend(linked_candidates)
            evidence_incident.detections.extend(linked_detection_rows)
            evidence_incident.events.extend(linked_event_rows)
            other_evidence_incident = incident_rows[-1]
            other_evidence_incident.candidates.append(unrelated_candidate)
            other_evidence_incident.detections.append(unrelated_detection)
            other_evidence_incident.events.append(unrelated_event)
            session.add_all(
                [
                    *incident_rows,
                    *linked_candidates,
                    unrelated_candidate,
                    *linked_event_rows,
                    unrelated_event,
                    *linked_detection_rows,
                    unrelated_detection,
                ]
            )
            await session.commit()

        counts_before_reads = await _row_counts(session_factory)

        snapshot = await repository.load(limit=50)
        boundary_groups = [
            row
            for row in snapshot.overview.detection_groups
            if row.rule_id == "POSTGRES_BOUNDARY_RULE"
        ]
        assert [row.device_id for row in boundary_groups] == [
            other_device_id,
            primary_device_id,
        ]
        primary_group = next(row for row in boundary_groups if row.device_id == primary_device_id)
        assert snapshot.overview.counts.enrolled_devices == 2
        assert snapshot.overview.counts.recent_devices == 1
        assert snapshot.overview.counts.stale_devices == 1
        assert snapshot.overview.counts.evidence_backed_incidents == 1
        assert snapshot.overview.counts.invalid_active_incidents == 7
        assert snapshot.overview.counts.security_signal_groups_24h == 2
        assert snapshot.overview.counts.security_signal_matches_24h == 3
        assert snapshot.overview.counts.informational_matches_24h == 1
        assert primary_group.match_count == 2
        assert primary_group.first_match_at == cutoff
        assert primary_group.last_match_at == evaluation_time - timedelta(hours=1)

        assert [row.id for row in snapshot.overview.attention] == [medium_id]
        assert resolved_id not in {row.id for row in snapshot.overview.attention}

        detection_group = await repository.load_detection_group(
            primary_device_id, "POSTGRES_BOUNDARY_RULE"
        )
        assert [row.id for row in detection_group] == [
            after_detection_id,
            inside_detection_id,
            cutoff_detection_id,
            before_detection_id,
        ]
        assert cross_device_detection_id not in {row.id for row in detection_group}

        evidence = await repository.load_incident_evidence(medium_id)
        assert evidence is not None
        assert evidence.incident_id == medium_id
        assert [row.id for row in evidence.candidates] == [
            linked_candidate_first_id,
            linked_candidate_second_id,
        ]
        assert [row.id for row in evidence.detections] == [
            linked_detection_first_id,
            linked_detection_second_id,
        ]
        assert [row.id for row in evidence.events] == [
            linked_event_first_id,
            linked_event_second_id,
        ]
        assert unrelated_candidate_id not in {row.id for row in evidence.candidates}
        assert unrelated_detection_id not in {row.id for row in evidence.detections}
        assert unrelated_event_id not in {row.id for row in evidence.events}

        other_evidence = await repository.load_incident_evidence(resolved_id)
        assert other_evidence is not None
        assert other_evidence.incident_id == resolved_id
        assert [row.id for row in other_evidence.candidates] == [unrelated_candidate_id]
        assert [row.id for row in other_evidence.detections] == [unrelated_detection_id]
        assert [row.id for row in other_evidence.events] == [unrelated_event_id]

        assert await _row_counts(session_factory) == counts_before_reads
    finally:
        try:
            async with session_factory() as session:
                devices = list(
                    (
                        await session.scalars(
                            select(Device).where(
                                Device.external_id.in_(
                                    (
                                        f"postgres-console-primary-{external_suffix}",
                                        f"postgres-console-other-{external_suffix}",
                                    )
                                )
                            )
                        )
                    ).all()
                )
                for device in devices:
                    await session.delete(device)
                await session.commit()
        finally:
            await repository.close()


@pytest.mark.asyncio
async def test_console_fixture_cleans_up_when_setup_commit_raises(tmp_path, monkeypatch) -> None:
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'cleanup.db'}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    disposed: list[bool] = []
    sqlalchemy_event.listen(engine.sync_engine, "engine_disposed", lambda _: disposed.append(True))
    monkeypatch.setenv("AEGISX_TEST_POSTGRES_URL", "postgresql+asyncpg://unused/test")
    monkeypatch.setattr(sys.modules[__name__], "create_async_engine", lambda *a, **kw: engine)
    original_commit = AsyncSession.commit
    fail_once = True

    async def commit_then_fail(session):
        nonlocal fail_once
        await original_commit(session)
        if fail_once:
            fail_once = False
            raise RuntimeError("setup failed after commit")

    monkeypatch.setattr(AsyncSession, "commit", commit_then_fail)
    try:
        with pytest.raises(RuntimeError, match="setup failed after commit"):
            await test_console_queries_on_migrated_postgresql_are_exact_and_read_only()
        assert disposed == [True]
        async with async_sessionmaker(engine)() as session:
            assert await session.scalar(select(func.count()).select_from(Device)) == 0
    finally:
        await engine.dispose()
