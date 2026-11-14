from collections.abc import Sequence
from datetime import UTC, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value

from aegisx_api.correlation.engine import CorrelationEngine
from aegisx_api.correlation.types import CorrelationEvidence, CorrelationResult
from aegisx_api.detection.behavior_risk import BEHAVIOR_SCORES
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.detection import Detection
from aegisx_api.models.event import Event
from aegisx_api.services.behavior import STRONG_COMMAND_STRATEGY_ID, behavior_candidates

_PROCESS_LISTENER_REASON = (
    "A listener-open transition was associated with the recently started process identity."
)


class CorrelationService:
    def __init__(self, engine: CorrelationEngine) -> None:
        self._engine = engine

    def strategy_ids_for(self, new_detections: Sequence[Detection]) -> tuple[str, ...]:
        legacy = self._engine.strategy_ids_for(new_detections)
        if any(detection.rule_id in BEHAVIOR_SCORES for detection in new_detections):
            return (*legacy, STRONG_COMMAND_STRATEGY_ID)
        return legacy

    async def correlate(
        self,
        session: AsyncSession,
        device_id: UUID,
        new_detections: Sequence[Detection],
        window: timedelta,
    ) -> Sequence[CorrelationCandidate]:
        self._restore_utc_timezone(new_detections, ())
        proposed = behavior_candidates(device_id, new_detections)
        added: list[CorrelationCandidate] = []
        if proposed:
            # Proposed candidates carry relationships but are not persistent yet.
            with session.no_autoflush:
                existing_keys = set(
                    (
                        await session.scalars(
                            select(CorrelationCandidate.correlation_key).where(
                                CorrelationCandidate.correlation_key.in_(
                                    tuple(candidate.correlation_key for candidate in proposed)
                                )
                            )
                        )
                    ).all()
                )
            for candidate in proposed:
                if candidate.correlation_key not in existing_keys:
                    session.add(candidate)
                    existing_keys.add(candidate.correlation_key)
                    added.append(candidate)
                else:
                    candidate.detections = []
                    candidate.events = []
        legacy = await self._correlate_listeners(session, device_id, new_detections, window)
        return (*added, *legacy)

    async def _correlate_listeners(
        self,
        session: AsyncSession,
        device_id: UUID,
        new_detections: Sequence[Detection],
        window: timedelta,
    ) -> Sequence[CorrelationCandidate]:
        listeners = tuple(
            detection for detection in new_detections if detection.rule_id == "LISTENER_OPENED"
        )
        if not listeners:
            return ()
        listener_pids = {
            pid
            for detection in listeners
            if (pid := self._positive_pid(detection.source_event.process_id)) is not None
        }
        if not listener_pids:
            return ()
        earliest = min(detection.timestamp for detection in listeners) - window
        latest = max(detection.timestamp for detection in listeners)
        process_events = tuple(
            (
                await session.scalars(
                    select(Event)
                    .where(
                        Event.device_id == device_id,
                        Event.event_type == "process.started",
                        Event.process_id.in_(listener_pids),
                        Event.timestamp >= earliest,
                        Event.timestamp <= latest,
                    )
                    .order_by(Event.timestamp, Event.id)
                )
            ).all()
        )
        self._restore_utc_timezone(listeners, process_events)

        results_by_key: dict[str, CorrelationResult] = {}
        for anchor in sorted(listeners, key=lambda item: (item.timestamp, item.id)):
            evidence = CorrelationEvidence(detections=(anchor,), events=process_events)
            for result in self._engine.evaluate((anchor,), evidence, window):
                if anchor.id in result.detection_ids:
                    results_by_key.setdefault(result.correlation_key, result)
        results = tuple(results_by_key.values())
        if not results:
            return ()

        existing_keys = set(
            (
                await session.scalars(
                    select(CorrelationCandidate.correlation_key).where(
                        CorrelationCandidate.correlation_key.in_(
                            tuple(result.correlation_key for result in results)
                        )
                    )
                )
            ).all()
        )
        detections_by_id = {detection.id: detection for detection in listeners}
        events_by_id = {event.id: event for event in process_events}
        events_by_id.update(
            {detection.source_event.id: detection.source_event for detection in listeners}
        )
        added_candidates: list[CorrelationCandidate] = []
        for result in results:
            if result.correlation_key in existing_keys:
                continue
            candidate = CorrelationCandidate(
                correlation_key=result.correlation_key,
                device_id=result.device_id,
                strategy_id=result.strategy_id,
                start_timestamp=result.start_timestamp,
                end_timestamp=result.end_timestamp,
                confidence=result.confidence,
                aggregate_score=result.aggregate_score,
                reason=_PROCESS_LISTENER_REASON,
                detections=[detections_by_id[item_id] for item_id in result.detection_ids],
                events=[events_by_id[item_id] for item_id in result.event_ids],
            )
            session.add(candidate)
            existing_keys.add(result.correlation_key)
            added_candidates.append(candidate)
        return added_candidates

    @staticmethod
    def _positive_pid(value: object) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            return None
        return value

    @staticmethod
    def _restore_utc_timezone(
        detections: Sequence[Detection],
        events: Sequence[Event],
    ) -> None:
        """Restore UTC on timestamps returned without tzinfo by SQLite test databases."""
        for event in events:
            if event.timestamp.tzinfo is None:
                set_committed_value(event, "timestamp", event.timestamp.replace(tzinfo=UTC))
        for detection in detections:
            event = detection.source_event
            if event.timestamp.tzinfo is None:
                set_committed_value(event, "timestamp", event.timestamp.replace(tzinfo=UTC))
            if detection.timestamp.tzinfo is None:
                set_committed_value(detection, "timestamp", detection.timestamp.replace(tzinfo=UTC))
