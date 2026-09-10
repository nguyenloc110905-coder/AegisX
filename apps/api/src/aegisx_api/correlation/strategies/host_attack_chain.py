from collections.abc import Sequence
from datetime import timedelta
from hashlib import sha256
from uuid import UUID

from aegisx_api.correlation.types import CorrelationResult
from aegisx_api.detection.defaults import BEHAVIORAL_RULE_IDS
from aegisx_api.models.detection import Detection

_HIGH_SEVERITIES = frozenset({"high", "critical"})


class HostAttackChainStrategy:
    """Groups behavioral detections on one device into an attack-chain candidate."""

    strategy_id = "HOST_ATTACK_CHAIN"
    name = "Host attack chain"
    description = (
        "Associates high-severity or multi-technique detections on the same device "
        "within the correlation window."
    )
    required_rule_ids = BEHAVIORAL_RULE_IDS

    def evaluate(
        self, evidence: Sequence[Detection], window: timedelta
    ) -> tuple[CorrelationResult, ...]:
        del window
        detections = tuple(
            detection
            for detection in evidence
            if detection.rule_id in BEHAVIORAL_RULE_IDS
        )
        if not detections:
            return ()

        by_device: dict[UUID, list[Detection]] = {}
        for detection in detections:
            by_device.setdefault(detection.device_id, []).append(detection)

        results: list[CorrelationResult] = []
        for device_id, device_detections in by_device.items():
            result = self._result_for_device(device_id, device_detections)
            if result is not None:
                results.append(result)
        return tuple(sorted(results, key=lambda item: item.correlation_key))

    def _result_for_device(
        self, device_id: UUID, detections: list[Detection]
    ) -> CorrelationResult | None:
        unique = list({detection.id: detection for detection in detections}.values())
        unique.sort(key=lambda item: (item.timestamp, item.id))
        rule_ids = {detection.rule_id for detection in unique}
        has_high = any(detection.severity in _HIGH_SEVERITIES for detection in unique)
        if len(rule_ids) < 2 and not has_high:
            return None

        aggregate = min(100, sum(detection.score_contribution for detection in unique))
        if aggregate < 30 and not has_high:
            return None

        confidence = "high" if len(rule_ids) >= 2 else "medium"
        techniques = ", ".join(sorted(rule_ids))
        detection_ids = tuple(detection.id for detection in unique)
        event_ids = tuple(
            dict.fromkeys(detection.source_event_id for detection in unique)
        )
        canonical = f"{self.strategy_id}|{device_id}|{','.join(str(item) for item in detection_ids)}"
        return CorrelationResult(
            correlation_key=sha256(canonical.encode()).hexdigest(),
            device_id=device_id,
            strategy_id=self.strategy_id,
            start_timestamp=unique[0].timestamp,
            end_timestamp=unique[-1].timestamp,
            confidence=confidence,
            aggregate_score=aggregate,
            detection_ids=detection_ids,
            event_ids=event_ids,
            reason=(
                f"{len(rule_ids)} technique(s) on this host: {techniques}. "
                f"Aggregate score {aggregate}."
            ),
        )
