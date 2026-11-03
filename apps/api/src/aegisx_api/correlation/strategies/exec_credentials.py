"""Temporal relationship, never executable causality or authorization proof."""

from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
from uuid import UUID

from pydantic import ValidationError

from aegisx_api.correlation.types import CorrelationEvidence, CorrelationResult
from aegisx_api.detection.rules.credentials import EffectiveUidZeroTransitionRule
from aegisx_api.detection.rules.execution import (
    FileDescriptorPathExecutionRule,
    TempPathExecutionRule,
)
from aegisx_api.models.detection import Detection
from aegisx_api.schemas.event import ProcessCredentialsChangedData, ProcessExecObservedData

EXEC_CONTEXT_RULE_IDS = frozenset({"EXEC_TEMP_PATH", "EXEC_FD_PATH"})
SEQUENCE_RULE_IDS = EXEC_CONTEXT_RULE_IDS | {"EFFECTIVE_UID_ZERO_TRANSITION"}
_REASON = (
    "An exec-context observation preceded a leader EUID-to-zero transition in the same "
    "canonical process incarnation; authorization unknown. This does not establish that the "
    "earlier file caused the change or remained the active image; not proof of exploitation."
)


@dataclass(frozen=True)
class _Member:
    detection: Detection
    identity: tuple[UUID, UUID, int, int]
    time_ns: int


class ExecCredentialSequenceStrategy:
    strategy_id = "EXEC_CONTEXT_THEN_EUID_ZERO"
    name = "Exec context followed by leader EUID zero"
    description = "Relates two observed facts without inferring an exploit or active file image."
    required_rule_ids = SEQUENCE_RULE_IDS

    def evaluate(
        self, evidence: CorrelationEvidence, window: timedelta
    ) -> tuple[CorrelationResult, ...]:
        if window < timedelta():
            return ()
        window_ns = (
            (window.days * 86400 + window.seconds) * 1_000_000 + window.microseconds
        ) * 1000
        executions, credentials = [], []
        seen = set()
        for detection in evidence.detections:
            if detection.id in seen:
                continue
            seen.add(detection.id)
            if detection.rule_id in EXEC_CONTEXT_RULE_IDS:
                if member := self._member(detection, credential=False):
                    executions.append(member)
            elif detection.rule_id == "EFFECTIVE_UID_ZERO_TRANSITION":
                if member := self._member(detection, credential=True):
                    credentials.append(member)
        chosen: dict[str, CorrelationResult] = {}
        for first in sorted(executions, key=lambda item: (item.time_ns, item.detection.id)):
            for last in sorted(credentials, key=lambda item: (item.time_ns, item.detection.id)):
                if (
                    first.identity != last.identity
                    or not 0 <= last.time_ns - first.time_ns <= window_ns
                ):
                    continue
                start, end = (
                    first.detection.source_event.timestamp,
                    last.detection.source_event.timestamp,
                )
                if (
                    start.tzinfo is None
                    or end.tzinfo is None
                    or start.utcoffset() is None
                    or end.utcoffset() is None
                    or start > end
                ):
                    continue
                key = sha256(
                    f"{self.strategy_id}|{'|'.join(map(str, first.identity))}".encode()
                ).hexdigest()
                chosen.setdefault(
                    key,
                    CorrelationResult(
                        correlation_key=key,
                        device_id=first.identity[0],
                        strategy_id=self.strategy_id,
                        start_timestamp=start,
                        end_timestamp=end,
                        confidence="low",
                        aggregate_score=20,
                        detection_ids=(first.detection.id, last.detection.id),
                        event_ids=(first.detection.source_event_id, last.detection.source_event_id),
                        reason=_REASON,
                    ),
                )
        return tuple(chosen[key] for key in sorted(chosen))

    @staticmethod
    def _member(detection: Detection, *, credential: bool) -> _Member | None:
        event = detection.source_event
        if (
            event.id != detection.source_event_id
            or event.device_id != detection.device_id
            or detection.timestamp != event.timestamp
            or detection.score_contribution != 10
            or detection.severity != "low"
        ):
            return None
        try:
            if credential:
                if EffectiveUidZeroTransitionRule().evaluate(event) is None:
                    return None
                data = ProcessCredentialsChangedData.model_validate(event.data)
                if data.tid != data.pid or data.task_start_time_ns != data.process_start_time_ns:
                    return None
                return _Member(
                    detection,
                    (event.device_id, data.boot_id, data.pid, data.process_start_time_ns),
                    data.kernel_entry_time_ns,
                )
            rule = (
                TempPathExecutionRule()
                if detection.rule_id == "EXEC_TEMP_PATH"
                else FileDescriptorPathExecutionRule()
            )
            if rule.evaluate(event) is None:
                return None
            executed = ProcessExecObservedData.model_validate(event.data)
            if (
                executed.boot_id is None
                or executed.process_start_time_ns is None
                or executed.kernel_event_time_ns is None
            ):
                return None
            return _Member(
                detection,
                (event.device_id, executed.boot_id, executed.pid, executed.process_start_time_ns),
                executed.kernel_event_time_ns,
            )
        except (ValidationError, TypeError, ValueError):
            return None
