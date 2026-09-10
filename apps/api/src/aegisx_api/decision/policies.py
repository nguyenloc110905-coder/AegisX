from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Literal

from aegisx_api.models.incident import Incident


@dataclass
class ActionDecisionOutcome:
    policy_id: str
    policy_version: int
    recommended_action: str
    approval_semantics: Literal["AUTO_EXECUTE", "REQUIRES_OPERATOR"]
    reason: str


class ActionDecisionPolicy(ABC):
    policy_id: str
    policy_version: int
    name: str
    description: str

    @abstractmethod
    def evaluate(self, incident: Incident) -> ActionDecisionOutcome | None:
        pass


class ActionPolicyRegistry:
    def __init__(self) -> None:
        self._policies: list[ActionDecisionPolicy] = []
        self._registered_keys: set[tuple[str, int]] = set()

    def register(self, policy: ActionDecisionPolicy) -> None:
        key = (policy.policy_id, policy.policy_version)
        if key in self._registered_keys:
            raise ValueError(
                f"Action Policy {policy.policy_id} v{policy.policy_version} is already registered"
            )

        self._registered_keys.add(key)
        self._policies.append(policy)

    def get_all_policies(self) -> list[ActionDecisionPolicy]:
        return self._policies

    def clear(self) -> None:
        self._policies.clear()
        self._registered_keys.clear()


# Global registry instance
registry = ActionPolicyRegistry()
