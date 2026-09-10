from aegisx_api.decision.policies import (
    ActionDecisionOutcome,
    ActionDecisionPolicy,
    registry,
)
from aegisx_api.models.incident import Incident


class HostAttackResponsePolicy(ActionDecisionPolicy):
    policy_id = "HOST_ATTACK_RESPONSE"
    policy_version = 1
    name = "Recommend operator response for host incidents"
    description = "Maps incident risk to a recommended action. Never auto-executes."

    def evaluate(self, incident: Incident) -> ActionDecisionOutcome | None:
        if incident.risk_score >= 86:
            action = "ISOLATE_NETWORK"
            reason = "Critical aggregate risk — isolate the host pending operator review."
        elif incident.risk_score >= 61:
            action = "INVESTIGATE"
            reason = "High aggregate risk — investigate process and network evidence."
        else:
            action = "MONITOR"
            reason = "Elevated activity — monitor and collect additional evidence."
        return ActionDecisionOutcome(
            policy_id=self.policy_id,
            policy_version=self.policy_version,
            recommended_action=action,
            approval_semantics="REQUIRES_OPERATOR",
            reason=reason,
        )


def register_default_action_policies() -> None:
    if any(
        policy.policy_id == "HOST_ATTACK_RESPONSE" for policy in registry.get_all_policies()
    ):
        return
    registry.register(HostAttackResponsePolicy())
