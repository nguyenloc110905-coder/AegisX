from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import event as sqlalchemy_event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from aegisx_api.db.base import Base
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.models.incident import Incident
from aegisx_api.operator.repository import OperatorRepository


def _device(*, device_id: UUID, name: str, last_seen_at: datetime) -> Device:
    return Device(
        id=device_id,
        external_id=f"console-{device_id}",
        name=name,
        os="Linux",
        os_version="Test Linux",
        kernel="6.12",
        architecture="x86_64",
        token_digest=device_id.hex * 2,
        is_active=True,
        last_seen_at=last_seen_at,
    )


def _event(*, event_id: UUID, device_id: UUID, timestamp: datetime) -> Event:
    return Event(
        id=event_id,
        device_id=device_id,
        schema_version=1,
        timestamp=timestamp,
        event_type="process.started",
        source="test",
        severity_hint="normal",
        data={"must_not": "reach overview"},
        metadata_={"must_not": "reach overview"},
        process_id=42,
        parent_process_id=1,
        executable="/usr/bin/python",
    )


def _detection(
    *,
    device_id: UUID,
    timestamp: datetime,
    rule_id: str,
    severity: str,
    score: int,
    detection_id: UUID | None = None,
) -> tuple[Event, Detection]:
    event_id = uuid4()
    detection_kwargs = {"id": detection_id} if detection_id is not None else {}
    return (
        _event(event_id=event_id, device_id=device_id, timestamp=timestamp),
        Detection(
            **detection_kwargs,
            device_id=device_id,
            source_event_id=event_id,
            rule_id=rule_id,
            timestamp=timestamp,
            severity=severity,
            score_contribution=score,
            reason="Verified rule match.",
            evidence_event_ids=[str(event_id)],
        ),
    )


def _candidate(
    *,
    candidate_id: UUID,
    device_id: UUID,
    timestamp: datetime,
    correlation_key: str,
) -> CorrelationCandidate:
    return CorrelationCandidate(
        id=candidate_id,
        device_id=device_id,
        correlation_key=correlation_key,
        strategy_id="PROCESS_LISTENER_ACTIVITY",
        start_timestamp=timestamp,
        end_timestamp=timestamp,
        confidence="low",
        aggregate_score=5,
        reason="Observed related activity.",
    )


def _incident(
    *,
    incident_id: UUID,
    device_id: UUID,
    title: str,
    status: str,
    severity: str,
    risk_score: int,
    last_evidence_at: datetime,
) -> Incident:
    resolved = status == "RESOLVED"
    return Incident(
        id=incident_id,
        device_id=device_id,
        incident_key=incident_id.hex * 2,
        policy_id="TEST_POLICY",
        policy_version=1,
        grouping_key="c" * 64,
        title=title,
        summary="Test evidence summary.",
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


def _attach_complete_evidence(
    incident: Incident,
    *,
    timestamp: datetime,
) -> tuple[CorrelationCandidate, Event, Detection]:
    event, detection = _detection(
        device_id=incident.device_id,
        timestamp=timestamp,
        rule_id="TEST_SECURITY_SIGNAL",
        severity="medium",
        score=20,
    )
    candidate_id = uuid4()
    candidate = _candidate(
        candidate_id=candidate_id,
        device_id=incident.device_id,
        timestamp=timestamp,
        correlation_key=candidate_id.hex * 2,
    )
    incident.candidates.append(candidate)
    incident.detections.append(detection)
    incident.events.append(event)
    return candidate, event, detection


@pytest.mark.asyncio
async def test_repository_loads_bounded_display_records_without_device_secret() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    now = datetime.now(UTC)
    device_id = uuid4()
    event_id = uuid4()
    detection_id = uuid4()
    async with session_factory() as session:
        session.add(
            Device(
                id=device_id,
                external_id="console-device",
                name="workstation",
                os="Linux",
                os_version="Test Linux",
                kernel="6.12",
                architecture="x86_64",
                token_digest="secret-digest-must-not-leak",  # noqa: S106
                is_active=True,
                last_seen_at=now,
            )
        )
        session.add(
            Event(
                id=event_id,
                device_id=device_id,
                schema_version=1,
                timestamp=now,
                event_type="process.started",
                source="test",
                severity_hint="normal",
                data={"pid": 42},
                metadata_={},
                process_id=42,
                parent_process_id=1,
                executable="/usr/bin/python",
            )
        )
        session.add(
            Detection(
                id=detection_id,
                device_id=device_id,
                source_event_id=event_id,
                rule_id="PROCESS_STARTED",
                timestamp=now,
                severity="informational",
                score_contribution=0,
                reason="Verified process start transition.",
                evidence_event_ids=[str(event_id)],
            )
        )
        session.add(
            CorrelationCandidate(
                device_id=device_id,
                correlation_key="a" * 64,
                strategy_id="PROCESS_LISTENER_ACTIVITY",
                start_timestamp=now,
                end_timestamp=now,
                confidence="low",
                aggregate_score=5,
                reason="Observed activity.",
            )
        )
        session.add(
            Incident(
                device_id=device_id,
                incident_key="b" * 64,
                policy_id="TEST_POLICY",
                policy_version=1,
                grouping_key="c" * 64,
                title="Test incident",
                summary="Test evidence summary.",
                status="OPEN",
                disposition="UNDETERMINED",
                severity="medium",
                risk_score=40,
                confidence="medium",
                promotion_score_threshold=30,
                promotion_confidence_threshold="medium",
                evidence_window_seconds=3600,
                first_evidence_at=now,
                last_evidence_at=now,
            )
        )
        await session.commit()

    select_statements: list[str] = []

    def capture_selects(
        _connection: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        if statement.lstrip().upper().startswith("SELECT"):
            select_statements.append(statement)

    sqlalchemy_event.listen(engine.sync_engine, "before_cursor_execute", capture_selects)
    repository = OperatorRepository(session_factory, engine=engine)
    snapshot = await repository.load(limit=1)

    assert snapshot.counts.devices == 1
    assert snapshot.counts.events == 1
    assert snapshot.counts.detections == 1
    assert snapshot.counts.candidates == 1
    assert snapshot.counts.open_incidents == 1
    assert snapshot.devices[0].name == "workstation"
    assert not hasattr(snapshot.devices[0], "token_digest")
    assert snapshot.events[0].event_type == "process.started"
    assert snapshot.detections[0].rule_id == "PROCESS_STARTED"
    assert snapshot.candidates[0].strategy_id == "PROCESS_LISTENER_ACTIVITY"
    assert snapshot.incidents[0].title == "Test incident"
    emitted_selects = "\n".join(select_statements)
    assert "devices.token_digest" not in emitted_selects
    assert "events.data" not in emitted_selects
    assert "events.metadata" not in emitted_selects

    await repository.close()


@pytest.mark.asyncio
async def test_repository_derives_enrollment_and_telemetry_status_at_boundaries() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    now = datetime(2026, 9, 11, 12, 0, tzinfo=UTC)
    device_rows = (
        ("recent", True, now - timedelta(seconds=90)),
        ("stale", True, now - timedelta(seconds=90, microseconds=1)),
        ("never", True, None),
        ("disabled", False, now),
    )
    async with session_factory() as session:
        for name, is_active, last_seen_at in device_rows:
            session.add(
                Device(
                    external_id=f"console-{name}",
                    name=name,
                    os="Linux",
                    os_version="test",
                    kernel="test",
                    architecture="x86_64",
                    token_digest=f"digest-{name}",
                    is_active=is_active,
                    last_seen_at=last_seen_at,
                )
            )
        await session.commit()

    repository = OperatorRepository(
        session_factory,
        engine=engine,
        stale_after=timedelta(seconds=90),
        now=lambda: now,
    )
    snapshot = await repository.load()
    status_by_name = {row.name: (row.enrollment, row.telemetry_status) for row in snapshot.devices}

    assert status_by_name == {
        "recent": ("enabled", "recent"),
        "stale": ("enabled", "stale"),
        "never": ("enabled", "never"),
        "disabled": ("disabled", "disabled"),
    }
    await repository.close()


@pytest.mark.asyncio
async def test_repository_loads_priority_and_inclusive_24_hour_overview() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    evaluation_time = datetime(2026, 9, 13, 12, 0, tzinfo=UTC)
    cutoff = evaluation_time - timedelta(hours=24)
    primary_device_id = UUID("00000000-0000-0000-0000-000000000010")
    secondary_device_id = UUID("00000000-0000-0000-0000-000000000020")
    async with session_factory() as session:
        session.add_all(
            [
                _device(
                    device_id=primary_device_id,
                    name="primary-workstation",
                    last_seen_at=evaluation_time - timedelta(seconds=90),
                ),
                _device(
                    device_id=secondary_device_id,
                    name="secondary-workstation",
                    last_seen_at=evaluation_time - timedelta(seconds=91),
                ),
                _incident(
                    incident_id=UUID("10000000-0000-0000-0000-000000000001"),
                    device_id=secondary_device_id,
                    title="Investigating high-risk activity",
                    status="INVESTIGATING",
                    severity="high",
                    risk_score=80,
                    last_evidence_at=evaluation_time - timedelta(minutes=2),
                ),
                _incident(
                    incident_id=UUID("10000000-0000-0000-0000-000000000002"),
                    device_id=primary_device_id,
                    title="Open critical activity",
                    status="OPEN",
                    severity="critical",
                    risk_score=90,
                    last_evidence_at=evaluation_time - timedelta(minutes=3),
                ),
                _incident(
                    incident_id=UUID("10000000-0000-0000-0000-000000000003"),
                    device_id=primary_device_id,
                    title="Resolved critical activity",
                    status="RESOLVED",
                    severity="critical",
                    risk_score=100,
                    last_evidence_at=evaluation_time - timedelta(minutes=1),
                ),
            ]
        )
        for detection in (
            _detection(
                device_id=primary_device_id,
                timestamp=cutoff,
                rule_id="LISTENER_OPENED",
                severity="low",
                score=5,
            ),
            _detection(
                device_id=primary_device_id,
                timestamp=evaluation_time - timedelta(hours=1),
                rule_id="LISTENER_OPENED",
                severity="low",
                score=5,
            ),
            _detection(
                device_id=secondary_device_id,
                timestamp=evaluation_time,
                rule_id="PROCESS_STARTED",
                severity="informational",
                score=0,
            ),
            _detection(
                device_id=primary_device_id,
                timestamp=cutoff - timedelta(microseconds=1),
                rule_id="LISTENER_OPENED",
                severity="low",
                score=5,
            ),
        ):
            session.add_all(detection)
        await session.commit()

    repository = OperatorRepository(
        session_factory,
        engine=engine,
        stale_after=timedelta(seconds=90),
        now=lambda: evaluation_time,
    )
    snapshot = await repository.load(limit=20)

    assert snapshot.overview.counts.enrolled_devices == 2
    assert snapshot.overview.counts.recent_devices == 1
    assert snapshot.overview.counts.stale_devices == 1
    assert snapshot.overview.counts.evidence_backed_incidents == 0
    assert snapshot.overview.counts.invalid_active_incidents == 2
    assert snapshot.overview.counts.security_signal_groups_24h == 1
    assert snapshot.overview.counts.security_signal_matches_24h == 2
    assert snapshot.overview.counts.informational_matches_24h == 1
    assert snapshot.overview.attention == ()
    assert snapshot.overview.detection_groups[0].match_count == 2
    assert snapshot.overview.detection_groups[0].first_match_at == cutoff
    assert snapshot.overview.detection_groups[0].last_match_at == evaluation_time - timedelta(
        hours=1
    )
    limited_snapshot = await repository.load(limit=1)
    assert len(limited_snapshot.overview.detection_groups) == 1
    assert limited_snapshot.overview.counts.security_signal_groups_24h == 1
    assert snapshot.overview.generated_at == evaluation_time
    assert not hasattr(snapshot.overview.detection_groups[0], "payload")
    assert snapshot.overview.attention == ()
    with pytest.raises(FrozenInstanceError):
        snapshot.overview.counts.enrolled_devices = 0  # type: ignore[misc]

    await repository.close()


@pytest.mark.asyncio
async def test_repository_orders_attention_by_incident_uuid_after_equal_priority() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    evaluation_time = datetime(2026, 9, 13, 12, 0, tzinfo=UTC)
    device_id = UUID("00000000-0000-0000-0000-000000000030")
    highest_risk_id = UUID("20000000-0000-0000-0000-000000000004")
    newest_id = UUID("20000000-0000-0000-0000-000000000003")
    later_id = UUID("20000000-0000-0000-0000-000000000002")
    earlier_id = UUID("20000000-0000-0000-0000-000000000001")
    tie_time = evaluation_time - timedelta(minutes=5)
    async with session_factory() as session:
        session.add(
            _device(device_id=device_id, name="tie-workstation", last_seen_at=evaluation_time)
        )
        incidents = [
            _incident(
                incident_id=newest_id,
                device_id=device_id,
                title="Newest equal-risk incident",
                status="OPEN",
                severity="medium",
                risk_score=50,
                last_evidence_at=evaluation_time - timedelta(minutes=1),
            ),
            _incident(
                incident_id=highest_risk_id,
                device_id=device_id,
                title="Highest-risk incident",
                status="OPEN",
                severity="medium",
                risk_score=60,
                last_evidence_at=evaluation_time - timedelta(minutes=10),
            ),
            _incident(
                incident_id=later_id,
                device_id=device_id,
                title="Second stable identifier",
                status="OPEN",
                severity="medium",
                risk_score=50,
                last_evidence_at=tie_time,
            ),
            _incident(
                incident_id=earlier_id,
                device_id=device_id,
                title="First stable identifier",
                status="OPEN",
                severity="medium",
                risk_score=50,
                last_evidence_at=tie_time,
            ),
        ]
        evidence = [
            item
            for incident in incidents
            for item in _attach_complete_evidence(
                incident,
                timestamp=incident.last_evidence_at,
            )
        ]
        session.add_all([*incidents, *evidence])
        await session.commit()

    repository = OperatorRepository(session_factory, engine=engine, now=lambda: evaluation_time)
    snapshot = await repository.load()

    assert [str(row.id) for row in snapshot.overview.attention] == [
        str(highest_risk_id),
        str(newest_id),
        str(earlier_id),
        str(later_id),
    ]
    await repository.close()


@pytest.mark.asyncio
async def test_repository_aggregates_many_detection_matches_without_deleting_history() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    evaluation_time = datetime(2026, 9, 13, 12, 0, tzinfo=UTC)
    device_id = UUID("00000000-0000-0000-0000-000000000040")
    async with session_factory() as session:
        session.add(
            _device(
                device_id=device_id,
                name="busy-workstation",
                last_seen_at=evaluation_time,
            )
        )
        for _ in range(1_000):
            session.add_all(
                _detection(
                    device_id=device_id,
                    timestamp=evaluation_time - timedelta(minutes=1),
                    rule_id="PROCESS_STARTED",
                    severity="informational",
                    score=0,
                )
            )
        await session.commit()

    repository = OperatorRepository(session_factory, engine=engine, now=lambda: evaluation_time)
    snapshot = await repository.load(limit=20)

    assert snapshot.overview.detection_groups == ()
    assert snapshot.overview.counts.security_signal_groups_24h == 0
    assert snapshot.overview.counts.security_signal_matches_24h == 0
    assert snapshot.overview.counts.informational_matches_24h == 1_000
    assert snapshot.counts.detections == 1_000
    await repository.close()


@pytest.mark.asyncio
async def test_repository_loads_exact_bounded_detection_group() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    evaluation_time = datetime(2026, 9, 13, 12, 0, tzinfo=UTC)
    device_one_id = UUID("00000000-0000-0000-0000-000000000050")
    device_two_id = UUID("00000000-0000-0000-0000-000000000060")
    first_tie_id = UUID("30000000-0000-0000-0000-000000000001")
    second_tie_id = UUID("30000000-0000-0000-0000-000000000002")
    matching_detections: list[Detection] = []

    async with session_factory() as session:
        session.add_all(
            [
                _device(
                    device_id=device_one_id,
                    name="first-drilldown-device",
                    last_seen_at=evaluation_time,
                ),
                _device(
                    device_id=device_two_id,
                    name="second-drilldown-device",
                    last_seen_at=evaluation_time,
                ),
            ]
        )
        for index in range(201):
            detection_pair = _detection(
                device_id=device_one_id,
                timestamp=evaluation_time
                if index < 2
                else evaluation_time - timedelta(seconds=index),
                rule_id="PROCESS_STARTED",
                severity="informational",
                score=0,
                detection_id=UUID(int=first_tie_id.int + index),
            )
            session.add_all(detection_pair)
            matching_detections.append(detection_pair[1])
        session.add_all(
            _detection(
                device_id=device_two_id,
                timestamp=evaluation_time + timedelta(minutes=1),
                rule_id="PROCESS_STARTED",
                severity="informational",
                score=0,
            )
        )
        session.add_all(
            _detection(
                device_id=device_one_id,
                timestamp=evaluation_time + timedelta(minutes=2),
                rule_id="LISTENER_OPENED",
                severity="low",
                score=5,
            )
        )
        await session.commit()

    repository = OperatorRepository(session_factory, engine=engine)

    zero_bounded_rows = await repository.load_detection_group(
        device_one_id, "PROCESS_STARTED", limit=0
    )
    assert [row.id for row in zero_bounded_rows] == [first_tie_id]
    assert zero_bounded_rows[0].source_event_id == matching_detections[0].source_event_id

    maximum_bounded_rows = await repository.load_detection_group(
        device_one_id, "PROCESS_STARTED", limit=9_999
    )
    assert len(maximum_bounded_rows) == 200
    assert [row.id for row in maximum_bounded_rows[:2]] == [first_tie_id, second_tie_id]
    assert matching_detections[-1].id not in {row.id for row in maximum_bounded_rows}
    await repository.close()


@pytest.mark.asyncio
async def test_repository_loads_independently_bounded_incident_evidence() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    evaluation_time = datetime(2026, 9, 13, 12, 0, tzinfo=UTC)
    device_id = UUID("00000000-0000-0000-0000-000000000070")
    incident_id = UUID("40000000-0000-0000-0000-000000000001")
    first_candidate_id = UUID("50000000-0000-0000-0000-000000000001")
    first_detection_id = UUID("60000000-0000-0000-0000-000000000001")
    first_event_id = UUID("70000000-0000-0000-0000-000000000001")
    incident = _incident(
        incident_id=incident_id,
        device_id=device_id,
        title="Bounded evidence incident",
        status="OPEN",
        severity="medium",
        risk_score=40,
        last_evidence_at=evaluation_time,
    )
    linked_candidates: list[CorrelationCandidate] = []
    linked_detections: list[Detection] = []
    linked_events: list[Event] = []

    async with session_factory() as session:
        session.add(
            _device(
                device_id=device_id,
                name="evidence-device",
                last_seen_at=evaluation_time,
            )
        )
        for index in range(201):
            timestamp = evaluation_time if index < 2 else evaluation_time - timedelta(seconds=index)
            event_id = UUID(int=first_event_id.int + index)
            detection_id = UUID(int=first_detection_id.int + index)
            candidate = _candidate(
                candidate_id=UUID(int=first_candidate_id.int + index),
                device_id=device_id,
                timestamp=timestamp,
                correlation_key=f"{index + 1:064x}",
            )
            event_row = _event(event_id=event_id, device_id=device_id, timestamp=timestamp)
            detection = Detection(
                id=detection_id,
                device_id=device_id,
                source_event_id=event_id,
                rule_id="PROCESS_STARTED",
                timestamp=timestamp,
                severity="informational",
                score_contribution=0,
                reason="Verified rule match.",
                evidence_event_ids=[str(event_id)],
            )
            linked_candidates.append(candidate)
            linked_detections.append(detection)
            linked_events.append(event_row)

        incident.candidates.extend(linked_candidates)
        incident.detections.extend(linked_detections)
        incident.events.extend(linked_events)
        session.add(incident)

        unrelated_event_id = uuid4()
        session.add_all(
            [
                _candidate(
                    candidate_id=uuid4(),
                    device_id=device_id,
                    timestamp=evaluation_time + timedelta(minutes=1),
                    correlation_key="f" * 64,
                ),
                _event(
                    event_id=unrelated_event_id,
                    device_id=device_id,
                    timestamp=evaluation_time + timedelta(minutes=1),
                ),
                Detection(
                    device_id=device_id,
                    source_event_id=unrelated_event_id,
                    rule_id="PROCESS_STARTED",
                    timestamp=evaluation_time + timedelta(minutes=1),
                    severity="informational",
                    score_contribution=0,
                    reason="Unrelated rule match.",
                    evidence_event_ids=[str(unrelated_event_id)],
                ),
            ]
        )
        await session.commit()

    select_statements: list[str] = []

    def capture_selects(
        _connection: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        if statement.lstrip().upper().startswith("SELECT"):
            select_statements.append(statement)

    sqlalchemy_event.listen(engine.sync_engine, "before_cursor_execute", capture_selects)
    repository = OperatorRepository(session_factory, engine=engine)

    minimum_bounded = await repository.load_incident_evidence(incident_id, limit=0)
    assert minimum_bounded is not None
    assert minimum_bounded.incident_id == incident_id
    assert [row.id for row in minimum_bounded.candidates] == [first_candidate_id]
    assert [row.id for row in minimum_bounded.detections] == [first_detection_id]
    assert [row.id for row in minimum_bounded.events] == [first_event_id]
    assert minimum_bounded.events[0].event_type == "process.started"
    assert minimum_bounded.events[0].process_id == 42
    assert minimum_bounded.events[0].executable == "/usr/bin/python"
    assert minimum_bounded.events[0].severity == "normal"
    assert minimum_bounded.detections[0].source_event_id == first_event_id
    assert not hasattr(minimum_bounded.events[0], "data")
    assert not hasattr(minimum_bounded.events[0], "metadata_")
    emitted_selects = "\n".join(select_statements)
    assert "events.data" not in emitted_selects
    assert "events.metadata" not in emitted_selects

    maximum_bounded = await repository.load_incident_evidence(incident_id, limit=9_999)
    assert maximum_bounded is not None
    assert len(maximum_bounded.candidates) == 200
    assert len(maximum_bounded.detections) == 200
    assert len(maximum_bounded.events) == 200
    assert [row.id for row in maximum_bounded.candidates[:2]] == [
        first_candidate_id,
        UUID(int=first_candidate_id.int + 1),
    ]
    assert [row.id for row in maximum_bounded.detections[:2]] == [
        first_detection_id,
        UUID(int=first_detection_id.int + 1),
    ]
    assert [row.id for row in maximum_bounded.events[:2]] == [
        first_event_id,
        UUID(int=first_event_id.int + 1),
    ]
    assert linked_candidates[-1].id not in {row.id for row in maximum_bounded.candidates}
    assert linked_detections[-1].id not in {row.id for row in maximum_bounded.detections}
    assert linked_events[-1].id not in {row.id for row in maximum_bounded.events}
    assert await repository.load_incident_evidence(uuid4()) is None
    await repository.close()


@pytest.mark.asyncio
async def test_detection_source_event_resolves_outside_snapshot_without_raw_payload() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    now = datetime(2026, 9, 13, 12, tzinfo=UTC)
    device_id = uuid4()
    old_event, detection = _detection(
        device_id=device_id,
        timestamp=now - timedelta(days=2),
        rule_id="PROCESS_STARTED",
        severity="informational",
        score=0,
    )
    newer_event = _event(event_id=uuid4(), device_id=device_id, timestamp=now)
    repository = OperatorRepository(factory, engine=engine, now=lambda: now)
    statements: list[str] = []

    def capture(_conn, _cursor, statement, _parameters, _context, _executemany):
        statements.append(statement)

    try:
        async with factory() as session:
            session.add(_device(device_id=device_id, name="source-event", last_seen_at=now))
            session.add_all([old_event, detection, newer_event])
            await session.commit()
        sqlalchemy_event.listen(engine.sync_engine, "before_cursor_execute", capture)
        snapshot = await repository.load(limit=1)
        assert [row.id for row in snapshot.events] == [newer_event.id]
        assert snapshot.detections[0].source_event_id == old_event.id
        statements.clear()
        event = await repository.load_event(old_event.id)
        assert event is not None
        assert event.id == old_event.id
        assert event.executable == "/usr/bin/python"
        assert not hasattr(event, "data")
        assert not hasattr(event, "metadata_")
        assert await repository.load_event(uuid4()) is None
        assert all("LIMIT" in query and "WHERE" in query for query in statements)
        assert all(
            "events.data" not in query and "events.metadata" not in query for query in statements
        )
    finally:
        await repository.close()


@pytest.mark.asyncio
async def test_same_device_rule_groups_keep_distinct_severity_and_score() -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    now = datetime(2026, 9, 13, 12, tzinfo=UTC)
    device_id = uuid4()
    repository = OperatorRepository(factory, engine=engine, now=lambda: now)
    try:
        async with factory() as session:
            session.add(_device(device_id=device_id, name="group-identity", last_seen_at=now))
            for severity, score in (("low", 5), ("low", 8), ("medium", 8)):
                session.add_all(
                    _detection(
                        device_id=device_id,
                        timestamp=now,
                        rule_id="SAME_RULE",
                        severity=severity,
                        score=score,
                    )
                )
            await session.commit()
        overview = (await repository.load()).overview
        assert overview.counts.security_signal_groups_24h == 3
        assert [
            (row.severity, row.score, row.match_count) for row in overview.detection_groups
        ] == [
            ("medium", 8, 1),
            ("low", 8, 1),
            ("low", 5, 1),
        ]
        rows = await repository.load_detection_group(
            device_id, "SAME_RULE", severity="low", score=8
        )
        assert [(row.severity, row.score) for row in rows] == [("low", 8)]
    finally:
        await repository.close()
