"""Automatic triage for strong observed command patterns, never confirmation."""

import hashlib
from datetime import UTC

from aegisx_api.detection.behavior_risk import calculate_behavior_risk
from aegisx_api.incident.policies import IncidentDecision, IncidentPromotionPolicy
from aegisx_api.models.correlation import CorrelationCandidate
from aegisx_api.services.behavior import (
    BEHAVIOR_REASON,
    STRONG_COMMAND_STRATEGY_ID,
    valid_behavior_detection,
    valid_command_observation,
)

STRONG_COMMAND_POLICY_ID = "STRONG_COMMAND_POLICY"


class StrongCommandPolicy(IncidentPromotionPolicy):
    policy_id = STRONG_COMMAND_POLICY_ID
    policy_version = 1
    name = "Strong observed command behavior"
    description = BEHAVIOR_REASON

    def __init__(self) -> None:
        self.supported_strategy_ids = [STRONG_COMMAND_STRATEGY_ID]

    def evaluate(self, candidate: CorrelationCandidate) -> IncidentDecision | None:
        if (
            candidate.strategy_id != STRONG_COMMAND_STRATEGY_ID
            or candidate.confidence != "high"
            or len(candidate.events) != 1
            or not candidate.detections
        ):
            return None
        event = candidate.events[0]
        observation = valid_command_observation(event)
        if (
            observation is None
            or event.device_id != candidate.device_id
            or candidate.start_timestamp != event.timestamp
            or candidate.end_timestamp != event.timestamp
            or any(
                not valid_behavior_detection(detection, event, candidate.device_id)
                for detection in candidate.detections
            )
        ):
            return None
        risk = calculate_behavior_risk(candidate.detections)
        if risk < 80 or candidate.aggregate_score != risk:
            return None
        key = hashlib.sha256(
            (
                f"{candidate.device_id}|{observation.pid}|"
                f"{observation.started_at.astimezone(UTC).isoformat()}|"
                f"{self.policy_id}|{self.policy_version}"
            ).encode()
        ).hexdigest()
        return IncidentDecision(
            policy_id=self.policy_id,
            policy_version=self.policy_version,
            grouping_key=key,
            title="Strong command behavior observed",
            summary=BEHAVIOR_REASON,
            score_threshold=80,
            confidence_threshold="high",
            trigger_candidate_id=candidate.id,
        )
