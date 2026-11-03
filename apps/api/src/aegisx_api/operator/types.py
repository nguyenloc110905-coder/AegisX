from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol
from uuid import UUID

TelemetryStatus = Literal["recent", "stale", "never", "disabled"]


@dataclass(frozen=True)
class DashboardCounts:
    devices: int
    events: int
    detections: int
    candidates: int
    open_incidents: int


@dataclass(frozen=True)
class OverviewCounts:
    enrolled_devices: int
    recent_devices: int
    stale_devices: int
    evidence_backed_incidents: int
    invalid_active_incidents: int
    security_signal_groups_24h: int
    security_signal_matches_24h: int
    informational_matches_24h: int


@dataclass(frozen=True)
class AttentionIncidentRow:
    id: UUID
    device_id: UUID
    device_name: str
    title: str
    severity: str
    risk_score: int
    status: str
    confidence: str
    disposition: str
    last_evidence_at: datetime


@dataclass(frozen=True)
class DetectionGroupRow:
    device_id: UUID
    device_name: str
    rule_id: str
    severity: str
    score: int
    match_count: int
    first_match_at: datetime
    last_match_at: datetime


@dataclass(frozen=True)
class OverviewSnapshot:
    counts: OverviewCounts
    attention: tuple[AttentionIncidentRow, ...]
    detection_groups: tuple[DetectionGroupRow, ...]
    generated_at: datetime


@dataclass(frozen=True)
class DeviceRow:
    id: UUID
    name: str
    os: str
    os_version: str
    kernel: str
    architecture: str
    enrollment: Literal["enabled", "disabled"]
    telemetry_status: TelemetryStatus
    last_seen_at: datetime | None


@dataclass(frozen=True)
class EventRow:
    id: UUID
    timestamp: datetime
    event_type: str
    process_id: int | None
    executable: str | None
    local_ip: str | None
    local_port: int | None
    remote_ip: str | None
    remote_port: int | None
    severity: str
    exec_file_provenance: dict[str, object] | None = None


@dataclass(frozen=True)
class DetectionRow:
    id: UUID
    source_event_id: UUID
    timestamp: datetime
    rule_id: str
    severity: str
    score: int
    reason: str


@dataclass(frozen=True)
class CandidateRow:
    id: UUID
    timestamp: datetime
    strategy_id: str
    confidence: str
    score: int
    reason: str


@dataclass(frozen=True)
class IncidentRow:
    id: UUID
    timestamp: datetime
    title: str
    severity: str
    risk_score: int
    status: str
    confidence: str
    disposition: str


@dataclass(frozen=True)
class DashboardSnapshot:
    counts: DashboardCounts
    overview: OverviewSnapshot
    devices: tuple[DeviceRow, ...]
    events: tuple[EventRow, ...]
    detections: tuple[DetectionRow, ...]
    candidates: tuple[CandidateRow, ...]
    incidents: tuple[IncidentRow, ...]


@dataclass(frozen=True)
class IncidentEvidenceSnapshot:
    incident_id: UUID
    candidates: tuple[CandidateRow, ...]
    detections: tuple[DetectionRow, ...]
    events: tuple[EventRow, ...]


class OperatorDataSource(Protocol):
    async def load(self, limit: int = 200) -> DashboardSnapshot: ...

    async def load_detection_group(
        self,
        device_id: UUID,
        rule_id: str,
        limit: int = 200,
        *,
        severity: str | None = None,
        score: int | None = None,
    ) -> tuple[DetectionRow, ...]: ...

    async def load_event(self, event_id: UUID) -> EventRow | None: ...

    async def load_incident_evidence(
        self, incident_id: UUID, limit: int = 200
    ) -> IncidentEvidenceSnapshot | None: ...
