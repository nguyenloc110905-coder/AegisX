"""Pure engine: recommendation only, with no I/O or clock dependence."""

from dataclasses import dataclass

from aegisx_api.decision.registry import DecisionPolicyRegistry
from aegisx_api.decision.types import DecisionResult, DecisionSnapshot, PolicyResolution


@dataclass(frozen=True)
class DecisionEngine:
    registry: DecisionPolicyRegistry

    def __post_init__(self) -> None:
        if not isinstance(self.registry, DecisionPolicyRegistry):
            raise ValueError("invalid decision registry")

    def evaluate(self, snapshot: DecisionSnapshot, resolution: PolicyResolution) -> DecisionResult:
        if not isinstance(snapshot, DecisionSnapshot) or not isinstance(
            resolution, PolicyResolution
        ):
            raise ValueError("invalid evaluation input")
        expected = self.registry.resolve(resolution.requested)
        if resolution != expected:
            return DecisionResult(
                resolution.requested,
                None,
                "BLOCKED",
                "NONE",
                ("POLICY_RESOLUTION_MISMATCH",),
                ("Policy resolution does not match the engine registry.",),
            )
        if resolution.policy is None:
            return DecisionResult(
                resolution.requested,
                None,
                "BLOCKED",
                "NONE",
                ("UNKNOWN_POLICY",),
                ("The requested policy identity and version are unavailable.",),
                missing_evidence=("A registered policy with the requested identity is required.",),
            )
        return resolution.policy.evaluate(snapshot)
