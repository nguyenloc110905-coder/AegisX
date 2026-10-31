from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import and_, case, func, select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.sql.elements import ColumnElement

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
from aegisx_api.operator.provenance import project_provenance
from aegisx_api.operator.types import (
    AttentionIncidentRow,
    CandidateRow,
    DashboardCounts,
    DashboardSnapshot,
    DetectionGroupRow,
    DetectionRow,
    DeviceRow,
    EventRow,
    IncidentEvidenceSnapshot,
    IncidentRow,
    OverviewCounts,
    OverviewSnapshot,
    TelemetryStatus,
)


def _bounded_limit(limit: int, *, maximum: int = 500) -> int:
    return min(max(limit, 1), maximum)


class OperatorRepository:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        engine: AsyncEngine | None = None,
        stale_after: timedelta = timedelta(seconds=90),
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._session_factory = session_factory
        self._engine = engine
        self._stale_after = stale_after
        self._now = now

    @classmethod
    def from_url(
        cls,
        database_url: str,
        *,
        stale_after: timedelta = timedelta(seconds=90),
    ) -> "OperatorRepository":
        engine = create_async_engine(database_url, pool_pre_ping=True)
        return cls(
            async_sessionmaker(engine, expire_on_commit=False),
            engine=engine,
            stale_after=stale_after,
        )

    async def load(self, limit: int = 200) -> DashboardSnapshot:
        bounded_limit = _bounded_limit(limit)
        current_time = self._now()
        cutoff = current_time - timedelta(hours=24)
        severity_rank = case(
            (Incident.severity == "critical", 4),
            (Incident.severity == "high", 3),
            (Incident.severity == "medium", 2),
            (Incident.severity == "low", 1),
            else_=0,
        )
        detection_severity_rank = case(
            (Detection.severity == "critical", 4),
            (Detection.severity == "high", 3),
            (Detection.severity == "medium", 2),
            (Detection.severity == "low", 1),
            else_=0,
        )
        detection_window = (
            Detection.timestamp >= cutoff,
            Detection.timestamp <= current_time,
        )
        security_signal_window = (*detection_window, Detection.score_contribution > 0)
        active_incident = Incident.status.in_(("OPEN", "INVESTIGATING"))
        has_candidate = (
            select(incident_correlation_candidates.c.candidate_id)
            .where(incident_correlation_candidates.c.incident_id == Incident.id)
            .exists()
        )
        has_detection = (
            select(incident_detections.c.detection_id)
            .where(incident_detections.c.incident_id == Incident.id)
            .exists()
        )
        has_event = (
            select(incident_events.c.event_id)
            .where(incident_events.c.incident_id == Incident.id)
            .exists()
        )
        complete_incident_evidence = and_(has_candidate, has_detection, has_event)
        async with self._session_factory() as session:
            enrolled_devices = await self._count(session, Device, Device.is_active.is_(True))
            recent_devices = await self._count(
                session,
                Device,
                and_(
                    Device.is_active.is_(True),
                    Device.last_seen_at >= current_time - self._stale_after,
                ),
            )
            evidence_backed_incidents = await self._count(
                session,
                Incident,
                and_(active_incident, complete_incident_evidence),
            )
            invalid_active_incidents = await self._count(
                session,
                Incident,
                and_(active_incident, ~complete_incident_evidence),
            )
            security_signal_matches_24h = await self._count(
                session,
                Detection,
                and_(*security_signal_window),
            )
            informational_matches_24h = await self._count(
                session,
                Detection,
                and_(*detection_window, Detection.score_contribution == 0),
            )
            detection_group_subquery = (
                select(
                    Detection.device_id,
                    Detection.rule_id,
                    Detection.severity,
                    Detection.score_contribution,
                )
                .where(*security_signal_window)
                .group_by(
                    Detection.device_id,
                    Detection.rule_id,
                    Detection.severity,
                    Detection.score_contribution,
                )
                .subquery()
            )
            security_signal_groups_24h = int(
                (await session.scalar(select(func.count()).select_from(detection_group_subquery)))
                or 0
            )
            attention = tuple(
                AttentionIncidentRow(
                    id=row.id,
                    device_id=row.device_id,
                    device_name=row.device_name,
                    title=row.title,
                    severity=row.severity,
                    risk_score=row.risk_score,
                    status=row.status,
                    confidence=row.confidence,
                    disposition=row.disposition,
                    last_evidence_at=self._as_utc(row.last_evidence_at),
                )
                for row in (
                    await session.execute(
                        select(
                            Incident.id,
                            Incident.device_id,
                            Device.name.label("device_name"),
                            Incident.title,
                            Incident.severity,
                            Incident.risk_score,
                            Incident.status,
                            Incident.confidence,
                            Incident.disposition,
                            Incident.last_evidence_at,
                        )
                        .join(Device, Device.id == Incident.device_id)
                        .where(active_incident, complete_incident_evidence)
                        .order_by(
                            severity_rank.desc(),
                            Incident.risk_score.desc(),
                            Incident.last_evidence_at.desc(),
                            Incident.id.asc(),
                        )
                        .limit(bounded_limit)
                    )
                ).all()
            )
            group_match_count = func.count(Detection.id).label("match_count")
            first_match_at = func.min(Detection.timestamp).label("first_match_at")
            last_match_at = func.max(Detection.timestamp).label("last_match_at")
            detection_groups = tuple(
                DetectionGroupRow(
                    device_id=row.device_id,
                    device_name=row.device_name,
                    rule_id=row.rule_id,
                    severity=row.severity,
                    score=row.score,
                    match_count=row.match_count,
                    first_match_at=self._as_utc(row.first_match_at),
                    last_match_at=self._as_utc(row.last_match_at),
                )
                for row in (
                    await session.execute(
                        select(
                            Detection.device_id,
                            func.min(Device.name).label("device_name"),
                            Detection.rule_id,
                            Detection.severity,
                            Detection.score_contribution.label("score"),
                            group_match_count,
                            first_match_at,
                            last_match_at,
                        )
                        .join(Device, Device.id == Detection.device_id)
                        .where(*security_signal_window)
                        .group_by(
                            Detection.device_id,
                            Detection.rule_id,
                            Detection.severity,
                            Detection.score_contribution,
                        )
                        .order_by(
                            detection_severity_rank.desc(),
                            Detection.score_contribution.desc(),
                            last_match_at.desc(),
                            Detection.device_id.asc(),
                            Detection.rule_id.asc(),
                        )
                        .limit(bounded_limit)
                    )
                ).all()
            )
            overview = OverviewSnapshot(
                counts=OverviewCounts(
                    enrolled_devices=enrolled_devices,
                    recent_devices=recent_devices,
                    stale_devices=enrolled_devices - recent_devices,
                    evidence_backed_incidents=evidence_backed_incidents,
                    invalid_active_incidents=invalid_active_incidents,
                    security_signal_groups_24h=security_signal_groups_24h,
                    security_signal_matches_24h=security_signal_matches_24h,
                    informational_matches_24h=informational_matches_24h,
                ),
                attention=attention,
                detection_groups=detection_groups,
                generated_at=current_time,
            )
            counts = DashboardCounts(
                devices=enrolled_devices,
                events=await self._count(session, Event),
                detections=await self._count(session, Detection),
                candidates=await self._count(session, CorrelationCandidate),
                open_incidents=await self._count(session, Incident, Incident.status == "OPEN"),
            )
            devices = tuple(
                DeviceRow(
                    id=row.id,
                    name=row.name,
                    os=row.os,
                    os_version=row.os_version,
                    kernel=row.kernel,
                    architecture=row.architecture,
                    enrollment="enabled" if row.is_active else "disabled",
                    telemetry_status=self._telemetry_status(
                        is_active=row.is_active,
                        last_seen_at=row.last_seen_at,
                        current_time=current_time,
                    ),
                    last_seen_at=row.last_seen_at,
                )
                for row in (
                    await session.execute(
                        select(
                            Device.id,
                            Device.name,
                            Device.os,
                            Device.os_version,
                            Device.kernel,
                            Device.architecture,
                            Device.is_active,
                            Device.last_seen_at,
                        )
                        .order_by(Device.last_seen_at.desc().nullslast())
                        .limit(bounded_limit)
                    )
                ).all()
            )
            events = tuple(
                EventRow(
                    id=row.id,
                    timestamp=row.timestamp,
                    event_type=row.event_type,
                    process_id=row.process_id,
                    executable=row.executable,
                    local_ip=row.local_ip,
                    local_port=row.local_port,
                    remote_ip=row.remote_ip,
                    remote_port=row.remote_port,
                    severity=row.severity_hint,
                )
                for row in (
                    await session.execute(
                        select(
                            Event.id,
                            Event.timestamp,
                            Event.event_type,
                            Event.process_id,
                            Event.executable,
                            Event.local_ip,
                            Event.local_port,
                            Event.remote_ip,
                            Event.remote_port,
                            Event.severity_hint,
                        )
                        .order_by(Event.timestamp.desc())
                        .limit(bounded_limit)
                    )
                ).all()
            )
            detections = tuple(
                DetectionRow(
                    id=row.id,
                    source_event_id=row.source_event_id,
                    timestamp=row.timestamp,
                    rule_id=row.rule_id,
                    severity=row.severity,
                    score=row.score_contribution,
                    reason=row.reason,
                )
                for row in (
                    await session.execute(
                        select(
                            Detection.id,
                            Detection.source_event_id,
                            Detection.timestamp,
                            Detection.rule_id,
                            Detection.severity,
                            Detection.score_contribution,
                            Detection.reason,
                        )
                        .order_by(Detection.timestamp.desc())
                        .limit(bounded_limit)
                    )
                ).all()
            )
            candidates = tuple(
                CandidateRow(
                    id=row.id,
                    timestamp=row.start_timestamp,
                    strategy_id=row.strategy_id,
                    confidence=row.confidence,
                    score=row.aggregate_score,
                    reason=row.reason,
                )
                for row in (
                    await session.execute(
                        select(
                            CorrelationCandidate.id,
                            CorrelationCandidate.start_timestamp,
                            CorrelationCandidate.strategy_id,
                            CorrelationCandidate.confidence,
                            CorrelationCandidate.aggregate_score,
                            CorrelationCandidate.reason,
                        )
                        .order_by(CorrelationCandidate.start_timestamp.desc())
                        .limit(bounded_limit)
                    )
                ).all()
            )
            incidents = tuple(
                IncidentRow(
                    id=row.id,
                    timestamp=row.last_evidence_at,
                    title=row.title,
                    severity=row.severity,
                    risk_score=row.risk_score,
                    status=row.status,
                    confidence=row.confidence,
                    disposition=row.disposition,
                )
                for row in (
                    await session.execute(
                        select(
                            Incident.id,
                            Incident.last_evidence_at,
                            Incident.title,
                            Incident.severity,
                            Incident.risk_score,
                            Incident.status,
                            Incident.confidence,
                            Incident.disposition,
                        )
                        .order_by(Incident.last_evidence_at.desc())
                        .limit(bounded_limit)
                    )
                ).all()
            )
        return DashboardSnapshot(
            counts=counts,
            overview=overview,
            devices=devices,
            events=events,
            detections=detections,
            candidates=candidates,
            incidents=incidents,
        )

    async def load_detection_group(
        self,
        device_id: UUID,
        rule_id: str,
        limit: int = 200,
        *,
        severity: str | None = None,
        score: int | None = None,
    ) -> tuple[DetectionRow, ...]:
        bounded_limit = _bounded_limit(limit, maximum=200)
        filters = [Detection.device_id == device_id, Detection.rule_id == rule_id]
        if severity is not None:
            filters.append(Detection.severity == severity)
        if score is not None:
            filters.append(Detection.score_contribution == score)
        async with self._session_factory() as session:
            rows = (
                await session.execute(
                    select(
                        Detection.id,
                        Detection.source_event_id,
                        Detection.timestamp,
                        Detection.rule_id,
                        Detection.severity,
                        Detection.score_contribution,
                        Detection.reason,
                    )
                    .where(*filters)
                    .order_by(Detection.timestamp.desc(), Detection.id.asc())
                    .limit(bounded_limit)
                )
            ).all()
        return tuple(
            DetectionRow(
                id=row.id,
                source_event_id=row.source_event_id,
                timestamp=self._as_utc(row.timestamp),
                rule_id=row.rule_id,
                severity=row.severity,
                score=row.score_contribution,
                reason=row.reason,
            )
            for row in rows
        )

    async def load_event(self, event_id: UUID) -> EventRow | None:
        async with self._session_factory() as session:
            row = (
                await session.execute(
                    select(
                        Event.id,
                        Event.timestamp,
                        Event.event_type,
                        Event.process_id,
                        Event.executable,
                        Event.local_ip,
                        Event.local_port,
                        Event.remote_ip,
                        Event.remote_port,
                        Event.severity_hint,
                        Event.source,
                    )
                    .where(Event.id == event_id)
                    .limit(1)
                )
            ).one_or_none()
            context = None
            if (
                row is not None
                and row.event_type == "process.exec_observed"
                and row.source == "process_ebpf"
            ):
                context = project_provenance(
                    await session.scalar(select(Event.data).where(Event.id == event_id).limit(1))
                )
        if row is None:
            return None
        return EventRow(
            id=row.id,
            timestamp=self._as_utc(row.timestamp),
            event_type=row.event_type,
            process_id=row.process_id,
            executable=row.executable,
            local_ip=row.local_ip,
            local_port=row.local_port,
            remote_ip=row.remote_ip,
            remote_port=row.remote_port,
            severity=row.severity_hint,
            exec_file_provenance=context,
        )

    async def load_incident_evidence(
        self,
        incident_id: UUID,
        limit: int = 200,
    ) -> IncidentEvidenceSnapshot | None:
        bounded_limit = _bounded_limit(limit, maximum=200)
        async with self._session_factory() as session:
            matching_incident_id = await session.scalar(
                select(Incident.id).where(Incident.id == incident_id).limit(1)
            )
            if matching_incident_id is None:
                return None

            candidate_rows = (
                await session.execute(
                    select(
                        CorrelationCandidate.id,
                        CorrelationCandidate.start_timestamp,
                        CorrelationCandidate.strategy_id,
                        CorrelationCandidate.confidence,
                        CorrelationCandidate.aggregate_score,
                        CorrelationCandidate.reason,
                    )
                    .join(
                        incident_correlation_candidates,
                        incident_correlation_candidates.c.candidate_id == CorrelationCandidate.id,
                    )
                    .where(incident_correlation_candidates.c.incident_id == incident_id)
                    .order_by(
                        CorrelationCandidate.start_timestamp.desc(),
                        CorrelationCandidate.id.asc(),
                    )
                    .limit(bounded_limit)
                )
            ).all()
            detection_rows = (
                await session.execute(
                    select(
                        Detection.id,
                        Detection.source_event_id,
                        Detection.timestamp,
                        Detection.rule_id,
                        Detection.severity,
                        Detection.score_contribution,
                        Detection.reason,
                    )
                    .join(
                        incident_detections,
                        incident_detections.c.detection_id == Detection.id,
                    )
                    .where(incident_detections.c.incident_id == incident_id)
                    .order_by(Detection.timestamp.desc(), Detection.id.asc())
                    .limit(bounded_limit)
                )
            ).all()
            event_rows = (
                await session.execute(
                    select(
                        Event.id,
                        Event.timestamp,
                        Event.event_type,
                        Event.process_id,
                        Event.executable,
                        Event.local_ip,
                        Event.local_port,
                        Event.remote_ip,
                        Event.remote_port,
                        Event.severity_hint,
                    )
                    .join(
                        incident_events,
                        incident_events.c.event_id == Event.id,
                    )
                    .where(incident_events.c.incident_id == incident_id)
                    .order_by(Event.timestamp.desc(), Event.id.asc())
                    .limit(bounded_limit)
                )
            ).all()

        return IncidentEvidenceSnapshot(
            incident_id=matching_incident_id,
            candidates=tuple(
                CandidateRow(
                    id=row.id,
                    timestamp=self._as_utc(row.start_timestamp),
                    strategy_id=row.strategy_id,
                    confidence=row.confidence,
                    score=row.aggregate_score,
                    reason=row.reason,
                )
                for row in candidate_rows
            ),
            detections=tuple(
                DetectionRow(
                    id=row.id,
                    source_event_id=row.source_event_id,
                    timestamp=self._as_utc(row.timestamp),
                    rule_id=row.rule_id,
                    severity=row.severity,
                    score=row.score_contribution,
                    reason=row.reason,
                )
                for row in detection_rows
            ),
            events=tuple(
                EventRow(
                    id=row.id,
                    timestamp=self._as_utc(row.timestamp),
                    event_type=row.event_type,
                    process_id=row.process_id,
                    executable=row.executable,
                    local_ip=row.local_ip,
                    local_port=row.local_port,
                    remote_ip=row.remote_ip,
                    remote_port=row.remote_port,
                    severity=row.severity_hint,
                )
                for row in event_rows
            ),
        )

    def _telemetry_status(
        self,
        *,
        is_active: bool,
        last_seen_at: datetime | None,
        current_time: datetime,
    ) -> TelemetryStatus:
        if not is_active:
            return "disabled"
        if last_seen_at is None:
            return "never"
        if last_seen_at.tzinfo is None:
            last_seen_at = last_seen_at.replace(tzinfo=UTC)
        if current_time.tzinfo is None:
            current_time = current_time.replace(tzinfo=UTC)
        return "recent" if last_seen_at >= current_time - self._stale_after else "stale"

    @staticmethod
    def _as_utc(value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    async def close(self) -> None:
        if self._engine is not None:
            await self._engine.dispose()

    @staticmethod
    async def _count(
        session: AsyncSession,
        model: type[Device]
        | type[Event]
        | type[Detection]
        | type[CorrelationCandidate]
        | type[Incident],
        criterion: ColumnElement[bool] | None = None,
    ) -> int:
        statement = select(func.count()).select_from(model)
        if criterion is not None:
            statement = statement.where(criterion)
        return int((await session.scalar(statement)) or 0)
