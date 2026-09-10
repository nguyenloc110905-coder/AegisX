from hashlib import sha256

from aegisx_api.incident.policies import (
    IncidentDecision,
    IncidentPromotionPolicy,
    registry,
)
from aegisx_api.models.correlation import CorrelationCandidate


class HostAttackChainPolicy(IncidentPromotionPolicy):
    policy_id = "HOST_ATTACK_CHAIN"
    policy_version = 1
    supported_strategy_ids = ["HOST_ATTACK_CHAIN"]
    name = "Promote host attack-chain candidates"
    description = "Creates or attaches an incident when a host attack-chain candidate is eligible."

    def evaluate(self, candidate: CorrelationCandidate) -> IncidentDecision | None:
        grouping_key = sha256(
            f"{self.policy_id}|{self.policy_version}|{candidate.device_id}".encode()
        ).hexdigest()
        techniques = sorted({detection.rule_id for detection in candidate.detections})
        title = "Suspicious activity on host"
        if len(techniques) == 1:
            title = f"Suspicious activity: {techniques[0]}"
        elif techniques:
            title = f"Multi-technique activity ({len(techniques)} rules)"
        return IncidentDecision(
            policy_id=self.policy_id,
            policy_version=self.policy_version,
            grouping_key=grouping_key,
            title=title[:256],
            summary=(candidate.reason or "Behavioral detections correlated on this device.")[:2048],
            score_threshold=30,
            confidence_threshold="medium",
            trigger_candidate_id=candidate.id,
        )


def register_default_incident_policies() -> None:
    if registry.get_policies_for_strategy("HOST_ATTACK_CHAIN"):
        return
    registry.register(HostAttackChainPolicy())
