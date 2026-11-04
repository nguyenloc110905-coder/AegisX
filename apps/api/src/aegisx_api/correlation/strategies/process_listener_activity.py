from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256

from aegisx_api.correlation.types import CorrelationEvidence, CorrelationResult
from aegisx_api.models.detection import Detection
from aegisx_api.models.event import Event


@dataclass(frozen=True)
class _ProcessEvidence:
    event: Event
    pid: int
    identity: str


@dataclass(frozen=True)
class _ListenerEvidence:
    detection: Detection
    event: Event
    pid: int


class ProcessListenerActivityStrategy:
    strategy_id = "PROCESS_LISTENER_ACTIVITY"
    name = "Process activity with opened listener"
    description = "Associates a proved listener transition with a recent process Event."
    required_rule_ids = frozenset({"LISTENER_OPENED"})

    def evaluate(
        self,
        evidence: CorrelationEvidence,
        window: timedelta,
    ) -> tuple[CorrelationResult, ...]:
        processes = tuple(
            process
            for event in evidence.events
            if (process := self._process_evidence(event)) is not None
        )
        listeners = tuple(
            listener
            for detection in evidence.detections
            if (listener := self._listener_evidence(detection)) is not None
        )
        earliest_by_identity: dict[str, _ListenerEvidence] = {}
        process_by_identity: dict[str, _ProcessEvidence] = {}

        for listener in sorted(listeners, key=lambda item: (item.event.timestamp, item.event.id)):
            eligible = [
                process for process in processes if self._is_eligible(process, listener, window)
            ]
            identities = {process.identity for process in eligible}
            if len(identities) != 1:
                continue
            identity = next(iter(identities))
            selected = min(
                (process for process in eligible if process.identity == identity),
                key=lambda item: (item.event.timestamp, item.event.id),
            )
            earliest_by_identity.setdefault(identity, listener)
            process_by_identity.setdefault(identity, selected)

        results = (
            self._result(process_by_identity[identity], listener, identity)
            for identity, listener in earliest_by_identity.items()
        )
        return tuple(sorted(results, key=lambda result: result.correlation_key))

    def _process_evidence(self, event: Event) -> _ProcessEvidence | None:
        if event.event_type != "process.started":
            return None
        pid = self._positive_pid(event.process_id or event.data.get("pid"))
        if pid is None:
            return None
        identity = self._identity(event, pid)
        if identity is None:
            return None
        return _ProcessEvidence(event=event, pid=pid, identity=identity)

    def _listener_evidence(self, detection: Detection) -> _ListenerEvidence | None:
        if detection.rule_id != "LISTENER_OPENED":
            return None
        event = detection.source_event
        pid = self._positive_pid(event.process_id or event.data.get("pid"))
        if pid is None:
            return None
        return _ListenerEvidence(detection=detection, event=event, pid=pid)

    def _identity(self, event: Event, pid: int) -> str | None:
        if event.process_boot_id is not None and event.process_start_time_ns is not None:
            return f"{event.device_id}|{event.process_boot_id}|{pid}|{event.process_start_time_ns}"
        started_at = self._started_at(event.data.get("started_at"))
        if started_at is None:
            return None
        return f"{event.device_id}|{pid}|{started_at.isoformat()}"

    @staticmethod
    def _positive_pid(value: object) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            return None
        return value

    @staticmethod
    def _started_at(value: object) -> datetime | None:
        if not isinstance(value, str):
            return None
        try:
            started_at = datetime.fromisoformat(value)
        except ValueError:
            return None
        if started_at.tzinfo is None or started_at.utcoffset() is None:
            return None
        return started_at.astimezone(UTC)

    @staticmethod
    def _is_eligible(
        process: _ProcessEvidence,
        listener: _ListenerEvidence,
        window: timedelta,
    ) -> bool:
        if process.event.device_id != listener.detection.device_id or process.pid != listener.pid:
            return False
        try:
            elapsed = listener.event.timestamp - process.event.timestamp
        except TypeError:
            return False
        return timedelta() <= elapsed <= window

    def _result(
        self,
        process: _ProcessEvidence,
        listener: _ListenerEvidence,
        identity: str,
    ) -> CorrelationResult:
        return CorrelationResult(
            correlation_key=sha256(f"{self.strategy_id}|{identity}".encode()).hexdigest(),
            device_id=listener.detection.device_id,
            strategy_id=self.strategy_id,
            start_timestamp=process.event.timestamp,
            end_timestamp=listener.event.timestamp,
            confidence="low",
            aggregate_score=listener.detection.score_contribution,
            detection_ids=(listener.detection.id,),
            event_ids=(process.event.id, listener.event.id),
            reason=(
                "A listener-open transition was associated with the "
                "recently started process identity."
            ),
        )
