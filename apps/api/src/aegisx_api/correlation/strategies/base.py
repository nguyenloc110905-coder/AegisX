from datetime import timedelta
from typing import Protocol

from aegisx_api.correlation.types import CorrelationEvidence, CorrelationResult


class CorrelationStrategy(Protocol):
    strategy_id: str
    name: str
    description: str
    required_rule_ids: frozenset[str]

    def evaluate(
        self, evidence: CorrelationEvidence, window: timedelta
    ) -> tuple[CorrelationResult, ...]: ...
