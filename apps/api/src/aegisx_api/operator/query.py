"""Explicit read-only projections. Never serialize ORM objects or token columns."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import Table, case, select
from sqlalchemy.sql.selectable import FromClause

from aegisx_api.models.correlation import (
    CorrelationCandidate,
    correlation_candidate_detections,
    correlation_candidate_events,
)
from aegisx_api.models.detection import Detection
from aegisx_api.models.device import Device
from aegisx_api.models.event import Event
from aegisx_api.models.incident import (
    Incident,
    IncidentStatusTransition,
    incident_correlation_candidates,
    incident_detections,
    incident_events,
)
from aegisx_api.operator.provenance import project_provenance, provenance_note
from aegisx_api.operator.repository import OperatorRepository
from aegisx_api.schemas.event import ProcessCredentialsChangedData


def _credential_column() -> Any:
    return case(
        (
            (Event.event_type == "process.credentials_changed")
            & (Event.source == "process_ebpf_credentials"),
            Event.data,
        ),
        else_=None,
    ).label("_credential_data")


def _project_credentials(row: dict[str, Any]) -> None:
    raw = row.pop("_credential_data", None)
    if raw is None:
        return
    try:
        row["credential_change"] = ProcessCredentialsChangedData.model_validate(raw).model_dump(
            mode="json"
        )
    except (ValidationError, TypeError):
        # Legacy/malformed DB evidence is not repaired or exposed as untyped JSON.
        row["credential_change"] = None


@dataclass(frozen=True)
class Filters:
    limit: int = 50
    offset: int = 0
    device: UUID | None = None
    since: datetime | None = None
    until: datetime | None = None
    severity: str | None = None
    rule: str | None = None
    event_type: str | None = None
    status: str | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.limit <= 200 or not 0 <= self.offset <= 100000:
            raise ValueError("invalid query bounds")
        if any(t is not None and t.tzinfo is None for t in (self.since, self.until)):
            raise ValueError("timezone is required")
        if self.since is not None and self.until is not None and self.since > self.until:
            raise ValueError("since must not follow until")


@dataclass(frozen=True)
class Projection:
    table: FromClause
    fields: tuple[str, ...]
    timestamp: str
    severity: str | None = None


_PROJECTIONS = {
    "devices": Projection(
        Device.__table__,
        (
            "id",
            "external_id",
            "name",
            "os",
            "os_version",
            "kernel",
            "architecture",
            "is_active",
            "last_seen_at",
            "created_at",
        ),
        "created_at",
    ),
    "events": Projection(
        Event.__table__,
        (
            "id",
            "device_id",
            "timestamp",
            "event_type",
            "source",
            "severity_hint",
            "process_id",
            "process_boot_id",
            "process_start_time_ns",
            "kernel_event_time_ns",
            "parent_process_id",
            "executable",
            "local_ip",
            "local_port",
            "remote_ip",
            "remote_port",
            "protocol",
            "connection_state",
            "ingested_at",
        ),
        "timestamp",
        "severity_hint",
    ),
    "detections": Projection(
        Detection.__table__,
        (
            "id",
            "device_id",
            "source_event_id",
            "timestamp",
            "rule_id",
            "severity",
            "score_contribution",
            "reason",
        ),
        "timestamp",
        "severity",
    ),
    "candidates": Projection(
        CorrelationCandidate.__table__,
        (
            "id",
            "device_id",
            "strategy_id",
            "start_timestamp",
            "end_timestamp",
            "confidence",
            "aggregate_score",
            "reason",
        ),
        "start_timestamp",
    ),
    "incidents": Projection(
        Incident.__table__,
        (
            "id",
            "device_id",
            "title",
            "summary",
            "status",
            "disposition",
            "severity",
            "risk_score",
            "confidence",
            "policy_id",
            "policy_version",
            "first_evidence_at",
            "last_evidence_at",
            "version",
            "closed_at",
        ),
        "last_evidence_at",
        "severity",
    ),
}
KINDS = {
    "device": "devices",
    "event": "events",
    "detection": "detections",
    "candidate": "candidates",
    "incident": "incidents",
}


def json_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return (
            value.replace(tzinfo=UTC).isoformat()
            if value.tzinfo is None
            else value.astimezone(UTC).isoformat()
        )
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, dict):
        return {key: json_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [json_value(item) for item in value]
    return value


class OperatorQueries(OperatorRepository):
    async def fd_summary(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        device: UUID | None = None,
        limit: int = 50,
        scan_limit: int = 20000,
    ) -> dict[str, Any]:
        from aegisx_api.operator.fd_summary import summarize_fd

        return await summarize_fd(
            self._session_factory,
            now=self._now,
            since=since,
            until=until,
            device=device,
            limit=limit,
            scan_limit=scan_limit,
        )

    async def list_rows(self, kind: str, filters: Filters) -> dict[str, Any]:
        spec = _PROJECTIONS[kind]
        c = spec.table.c
        statement = select(*(c[name] for name in spec.fields))
        if kind == "events":
            statement = statement.add_columns(_credential_column())
        if filters.device is not None:
            statement = (
                statement.where(c.id == filters.device)
                if kind == "devices"
                else statement.where(c.device_id == filters.device)
            )
        for bound, comparison in ((filters.since, "since"), (filters.until, "until")):
            if bound is not None:
                statement = (
                    statement.where(c[spec.timestamp] >= bound)
                    if comparison == "since"
                    else statement.where(c[spec.timestamp] <= bound)
                )
        if filters.severity is not None:
            if spec.severity is None:
                raise ValueError("severity is unavailable for this kind")
            statement = statement.where(c[spec.severity] == filters.severity)
        for value, target, column in (
            (filters.rule, "detections", "rule_id"),
            (filters.event_type, "events", "event_type"),
            (filters.status, "incidents", "status"),
        ):
            if value is not None:
                if kind != target:
                    raise ValueError("filter is unavailable for this kind")
                statement = statement.where(c[column] == value)
        statement = (
            statement.order_by(c[spec.timestamp].desc(), c.id.asc())
            .limit(filters.limit + 1)
            .offset(filters.offset)
        )
        async with self._session_factory() as session:
            rows = (await session.execute(statement)).mappings().all()
        result = [json_value(dict(row)) for row in rows[: filters.limit]]
        if kind == "events":
            for row in result:
                _project_credentials(row)
        if kind == "devices":
            for row, raw in zip(result, rows, strict=False):
                row["telemetry_status"] = self._telemetry_status(
                    is_active=raw["is_active"],
                    last_seen_at=raw["last_seen_at"],
                    current_time=self._now(),
                )
        return {
            "rows": result,
            "limit": filters.limit,
            "offset": filters.offset,
            "has_more": len(rows) > filters.limit,
            "order": "timestamp_desc,id_asc",
        }

    async def _references(
        self, table: Table, owner: str, owner_id: UUID, target: str
    ) -> dict[str, Any]:
        async with self._session_factory() as session:
            rows = (
                await session.scalars(
                    select(table.c[target])
                    .where(table.c[owner] == owner_id)
                    .order_by(table.c[target])
                    .limit(201)
                )
            ).all()
        return {"ids": [str(id_) for id_ in rows[:200]], "has_more": len(rows) > 200, "limit": 200}

    async def show(self, kind: str, object_id: UUID) -> dict[str, Any] | None:
        spec = _PROJECTIONS[KINDS[kind]]
        c = spec.table.c
        async with self._session_factory() as session:
            statement = select(*(c[name] for name in spec.fields)).where(c.id == object_id)
            if kind == "event":
                # Select the original JSON object, not numeric JSON scalars:
                # SQLite scalar extraction can coerce booleans into integers.
                statement = statement.add_columns(
                    _credential_column(),
                    case(
                        (
                            (Event.event_type == "process.exec_observed")
                            & (Event.source == "process_ebpf"),
                            Event.data,
                        ),
                        else_=None,
                    ).label("_provenance_data"),
                )
            raw = (await session.execute(statement)).mappings().one_or_none()
            if raw is None:
                return None
            result: dict[str, Any] = json_value(dict(raw))
            if kind == "event":
                _project_credentials(result)
                context = project_provenance(result.pop("_provenance_data", None))
                if context is not None:
                    result["exec_file_provenance"] = context
                    result["exec_file_provenance_note"] = provenance_note(context)
            if kind == "device":
                result["telemetry_status"] = self._telemetry_status(
                    is_active=raw["is_active"],
                    last_seen_at=raw["last_seen_at"],
                    current_time=self._now(),
                )
            if kind == "detection":
                ids = await session.scalar(
                    select(Detection.evidence_event_ids).where(Detection.id == object_id)
                )
                result["evidence_event_ids"] = (ids or [])[:200]
                result["evidence_has_more"] = len(ids or []) > 200
            if kind == "incident":
                t = IncidentStatusTransition.__table__.c
                rows = (
                    (
                        await session.execute(
                            select(
                                t.id,
                                t.from_status,
                                t.from_disposition,
                                t.to_status,
                                t.to_disposition,
                                t.actor_type,
                                t.actor_id,
                                t.reason,
                                t.occurred_at,
                                t.incident_version,
                            )
                            .where(t.incident_id == object_id)
                            .order_by(t.occurred_at, t.id)
                            .limit(201)
                        )
                    )
                    .mappings()
                    .all()
                )
                result["timeline"] = {
                    "rows": [json_value(dict(row)) for row in rows[:200]],
                    "has_more": len(rows) > 200,
                    "limit": 200,
                }
        links = []
        if kind == "candidate":
            links = [
                ("events", correlation_candidate_events, "candidate_id", "event_id"),
                ("detections", correlation_candidate_detections, "candidate_id", "detection_id"),
            ]
        elif kind == "incident":
            links = [
                ("events", incident_events, "incident_id", "event_id"),
                ("detections", incident_detections, "incident_id", "detection_id"),
                ("candidates", incident_correlation_candidates, "incident_id", "candidate_id"),
            ]
        if links:
            result["evidence"] = {
                name: await self._references(table, owner, object_id, target)
                for name, table, owner, target in links
            }
        return result
