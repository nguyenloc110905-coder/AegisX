from uuid import UUID, uuid5

from aegisx_agent.events import NormalizedEvent
from aegisx_agent.local_store import LocalTelemetryStore
from aegisx_agent.local_types import CoverageGap, CoverageGapCategory

AEGISX_COVERAGE_GAP_NAMESPACE = UUID("a4c76c02-b3cc-55cc-9d0c-9d305c76d0e4")

_REALTIME_CATEGORIES = frozenset(
    {
        CoverageGapCategory.RING_BUFFER_LOSS,
        CoverageGapCategory.HELPER_DISCONNECTED,
        CoverageGapCategory.HELPER_PROTOCOL_ERROR,
        CoverageGapCategory.REALTIME_UNSUPPORTED,
        CoverageGapCategory.REALTIME_PERMISSION_DENIED,
        CoverageGapCategory.REALTIME_START_FAILURE,
        CoverageGapCategory.REALTIME_RECONCILIATION_MISMATCH,
    }
)


def _component(category: CoverageGapCategory) -> str:
    if category in {
        CoverageGapCategory.CREDENTIAL_UNSUPPORTED,
        CoverageGapCategory.CREDENTIAL_PERMISSION_DENIED,
        CoverageGapCategory.CREDENTIAL_START_FAILURE,
        CoverageGapCategory.CREDENTIAL_CAPTURE_FAILURE,
        CoverageGapCategory.CREDENTIAL_RECORD_LOSS,
    }:
        return "realtime_credentials"
    if category in _REALTIME_CATEGORIES:
        return "realtime_process"
    if category in {
        CoverageGapCategory.CLOCK_DISCONTINUITY,
        CoverageGapCategory.CLOCK_REGRESSION,
    }:
        return "clock"
    return "local_store"


class CoverageReporter:
    def __init__(self, external_device_id: str) -> None:
        if not external_device_id:
            raise ValueError("external_device_id must not be empty")
        self._external_device_id = external_device_id

    def _event(self, gap: CoverageGap) -> NormalizedEvent:
        canonical_name = "|".join(
            (
                self._external_device_id,
                str(gap.id),
                gap.started_at.isoformat(),
                gap.category.value,
            )
        )
        event_id = uuid5(AEGISX_COVERAGE_GAP_NAMESPACE, canonical_name)
        return NormalizedEvent(
            id=str(event_id),
            timestamp=gap.ended_at,
            event_type="telemetry.coverage_gap",
            source="coverage_reporter",
            severity_hint="normal",
            data={
                "gap_id": str(event_id),
                "component": _component(gap.category),
                "category": gap.category.value,
                "started_at": gap.started_at.isoformat(),
                "ended_at": gap.ended_at.isoformat(),
                "dropped_event_count": gap.dropped_event_count,
                "recovery_mode": gap.recovery_mode.value,
                "reason": gap.reason,
            },
            metadata={},
        )

    def flush(self, store: LocalTelemetryStore) -> int:
        reported = 0
        for gap in store.unreported_closed_gaps():
            store.report_gap(gap.id, self._event(gap))
            reported += 1
        return reported


__all__ = ["AEGISX_COVERAGE_GAP_NAMESPACE", "CoverageReporter"]
