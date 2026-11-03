from collections.abc import Sequence
from datetime import UTC, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value

from aegisx_api.correlation.engine import CorrelationEngine
from aegisx_api.correlation.strategies.exec_credentials import (
    EXEC_CONTEXT_RULE_IDS,
    SEQUENCE_RULE_IDS,
)
from aegisx_api.correlation.types import CorrelationEvidence, CorrelationResult
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.detection import Detection
from aegisx_api.models.event import Event
from aegisx_api.services.exec_credential_evidence import (
    load_exec_credential_detections,
)


class CorrelationService:
    def __init__(self, engine: CorrelationEngine) -> None:
        self._engine = engine

    def strategy_ids_for(self, new_detections: Sequence[Detection]) -> tuple[str, ...]:
        return self._engine.strategy_ids_for(new_detections)

    async def correlate(
        self,
        session: AsyncSession,
        device_id: UUID,
        new_detections: Sequence[Detection],
        window: timedelta,
    ) -> Sequence[CorrelationCandidate]:
        listeners = tuple(
            detection for detection in new_detections if detection.rule_id == "LISTENER_OPENED"
        )
        listener_pids = {
            pid
            for detection in listeners
            if (pid := self._positive_pid(detection.source_event.process_id)) is not None
        }
        process_events: tuple[Event, ...] = ()
        if listener_pids:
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
        sequence_detections = await load_exec_credential_detections(
            session, device_id, new_detections, window
        )
        self._restore_utc_timezone(sequence_detections, ())
        sequence_events = {item.source_event_id: item.source_event for item in sequence_detections}
        sequence_results: list[CorrelationResult] = []
        for anchor in new_detections:
            if anchor.rule_id not in SEQUENCE_RULE_IDS:
                continue
            event = anchor.source_event
            # Include only opposite-kind peers for this anchor, never an old
            # same-kind pair that could turn unrelated input into reconciliation.
            peers = tuple(
                peer
                for peer in sequence_detections
                if (peer.rule_id in EXEC_CONTEXT_RULE_IDS)
                != (anchor.rule_id in EXEC_CONTEXT_RULE_IDS)
                and (
                    peer.source_event.process_boot_id,
                    peer.source_event.process_id,
                    peer.source_event.process_start_time_ns,
                )
                == (event.process_boot_id, event.process_id, event.process_start_time_ns)
            )
            evidence = CorrelationEvidence((anchor, *peers), ())
            sequence_results.extend(
                result
                for result in self._engine.evaluate((anchor,), evidence, window)
                if anchor.id in result.detection_ids
            )
        for result in sorted(
            sequence_results,
            key=lambda item: (
                sequence_events[item.event_ids[0]].kernel_event_time_ns or 0,
                int(sequence_events[item.event_ids[1]].data["kernel_entry_time_ns"]),
                item.detection_ids,
            ),
        ):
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
        detections_by_id = {
            detection.id: detection for detection in (*listeners, *sequence_detections)
        }
        events_by_id = {event.id: event for event in process_events}
        events_by_id.update(
            {detection.source_event.id: detection.source_event for detection in listeners}
        )
        events_by_id.update(sequence_events)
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
                reason=result.reason,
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
