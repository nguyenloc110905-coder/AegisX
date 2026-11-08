"""Only the approved conservative recommendation policy is registered."""

from aegisx_api.decision.engine import DecisionEngine
from aegisx_api.decision.policy import DecisionPolicy
from aegisx_api.decision.registry import DecisionPolicyRegistry


def create_default_decision_engine() -> DecisionEngine:
    return DecisionEngine(
        DecisionPolicyRegistry(
            (
                DecisionPolicy(
                    policy_id="HUMAN_REVIEW_ONLY",
                    policy_version=1,
                    description="Human review of active incidents; no execution authority.",
                ),
            )
        )
    )
