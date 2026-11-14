"""Build evidence-bounded candidates from explicit, complete snapshot commands."""

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from pydantic import ValidationError

from aegisx_api.detection.behavior_risk import BEHAVIOR_SCORES, calculate_behavior_risk
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.models.detection import Detection
from aegisx_api.models.event import Event
from aegisx_api.schemas.event import ProcessCommandLineObservedData

STRONG_COMMAND_STRATEGY_ID = "STRONG_COMMAND_BEHAVIOR_V1"
BEHAVIOR_REASON = (
    "Complete snapshot argv contains an explicit command behavior pattern. "
    "High confidence describes the observed command pattern, not malware certainty "
    "or proof that the command completed."
)


@dataclass(frozen=True)
class CommandObservation:
    pid: int
    started_at: datetime


def valid_command_observation(event: Event) -> CommandObservation | None:
    if (
        event.event_type != "process.command_line_observed"
        or event.source != "process_snapshot"
        or not isinstance(event.data, dict)
        or event.data.get("command_line_complete") is not True
        or not isinstance(event.timestamp, datetime)
        or event.timestamp.tzinfo is None
        or event.timestamp.utcoffset() is None
    ):
        return None
    data = event.data
    argv = data.get("command_line")
    executable = data.get("executable")
    if (
        type(data.get("pid")) is not int
        or type(data.get("ppid")) is not int
        or type(event.process_id) is not int
        or not isinstance(data.get("started_at"), (str, datetime))
        or not isinstance(argv, list)
        or not 1 <= len(argv) <= 64
        or not all(isinstance(arg, str) and "\0" not in arg for arg in argv)
        or not argv[0]
        or sum(len(arg) for arg in argv) > 4096
        or not isinstance(executable, str)
        or not executable
        or "\0" in executable
        or event.process_id != data["pid"]
        or event.executable != executable
    ):
        return None
    try:
        parsed = ProcessCommandLineObservedData.model_validate(data)
    except ValidationError:
        return None
    if parsed.started_at > event.timestamp:
        return None
    return CommandObservation(pid=parsed.pid, started_at=parsed.started_at)


def valid_behavior_detection(detection: Detection, event: Event, device_id: UUID) -> bool:
    return (
        detection.rule_id in BEHAVIOR_SCORES
        and type(detection.score_contribution) is int
        and detection.score_contribution == BEHAVIOR_SCORES[detection.rule_id]
        and detection.device_id == device_id == event.device_id
        and detection.source_event_id == event.id
        and detection.source_event.id == event.id
        and detection.source_event.device_id == device_id
        and detection.timestamp == event.timestamp
        and detection.evidence_event_ids == [str(event.id)]
    )


def behavior_candidates(
    device_id: UUID, detections: Sequence[Detection]
) -> tuple[CorrelationCandidate, ...]:
    groups: dict[UUID, list[Detection]] = {}
    for detection in detections:
        if detection.rule_id in BEHAVIOR_SCORES:
            groups.setdefault(detection.source_event_id, []).append(detection)
    candidates: list[CorrelationCandidate] = []
    for event_id, group in groups.items():
        event = group[0].source_event
        if valid_command_observation(event) is None or any(
            not valid_behavior_detection(detection, event, device_id) for detection in group
        ):
            continue
        unique = {detection.id: detection for detection in group}
        evidence = list(unique.values())
        risk = calculate_behavior_risk(evidence)
        if risk < 80:
            continue
        key = hashlib.sha256(
            f"{device_id}|{event_id}|{STRONG_COMMAND_STRATEGY_ID}".encode()
        ).hexdigest()
        candidates.append(
            CorrelationCandidate(
                correlation_key=key,
                device_id=device_id,
                strategy_id=STRONG_COMMAND_STRATEGY_ID,
                start_timestamp=event.timestamp,
                end_timestamp=event.timestamp,
                confidence="high",
                aggregate_score=risk,
                reason=BEHAVIOR_REASON,
                detections=evidence,
                events=[event],
            )
        )
    return tuple(candidates)
