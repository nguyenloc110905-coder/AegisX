"""Immutable exact-identity policy selection; registry order has no meaning."""

from dataclasses import dataclass

from aegisx_api.decision.policy import DecisionPolicy
from aegisx_api.decision.types import PolicyRef, PolicyResolution, _digest


@dataclass(frozen=True)
class DecisionPolicyRegistry:
    policies: tuple[DecisionPolicy, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.policies, tuple):
            raise ValueError("policies must be an immutable tuple")
        seen: set[PolicyRef] = set()
        for policy in self.policies:
            if not isinstance(policy, DecisionPolicy):
                raise ValueError("invalid policy artifact")
            if policy.ref in seen:
                raise ValueError("duplicate policy key creates ambiguous selection")
            seen.add(policy.ref)

    @property
    def digest(self) -> str:
        return _digest(sorted(policy.digest for policy in self.policies))

    def resolve(self, requested: PolicyRef) -> PolicyResolution:
        if not isinstance(requested, PolicyRef):
            raise ValueError("policy selection requires an explicit identity and version")
        for policy in self.policies:
            if policy.ref == requested:
                return PolicyResolution(requested, policy, None, self.digest)
        return PolicyResolution(requested, None, "UNKNOWN_POLICY", self.digest)
