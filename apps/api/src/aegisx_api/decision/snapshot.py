"""Bounded evidence projection and deterministic identity; caller owns isolation.

Production callers must supply a short REPEATABLE READ transaction. This loader
does not begin, commit, retry, or change its caller's transaction. Raw telemetry,
textual reasons and ORM relationship collections are never loaded.
"""

import hashlib
import json
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any, cast
from uuid import UUID

from sqlalchemy import Select, case, func, literal, select, union_all
from sqlalchemy.ext.asyncio import AsyncSession

from aegisx_api.decision.types import (
    EVALUATOR_VERSION,
    INPUT_FORMAT_VERSION,
    MAX_EVIDENCE_REFERENCES,
    DecisionSnapshot,
    EvidenceKind,
    EvidenceRef,
    IncidentAssessment,
    PolicyResolution,
)
from aegisx_api.models.correlation import (
    CorrelationCandidate,
    correlation_candidate_detections,
    correlation_candidate_events,
)
from aegisx_api.models.detection import Detection
from aegisx_api.models.event import Event
from aegisx_api.models.incident import (
    Incident,
    incident_correlation_candidates,
    incident_detections,
    incident_events,
)


class SnapshotError(ValueError):
    """A bounded domain failure; no partial snapshot can be evaluated."""


class IncidentNotFoundError(SnapshotError):
    """The selected Incident does not exist."""


class EvidenceLimitExceededError(SnapshotError):
    """Evidence or source-chain membership exceeds the configured bound."""


class InvalidEvidenceGraphError(SnapshotError):
    """Evidence is missing, malformed, inconsistent, or belongs to another device."""


def _json_value(value: object) -> str:
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("canonical datetime must be timezone aware")
        return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    raise TypeError("unsupported canonical value")


def _hash(value: object) -> str:
    encoded = json.dumps(
        value,
        default=_json_value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _valid_digest(value: str) -> None:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(c not in "0123456789abcdef" for c in value)
    ):
        raise ValueError("invalid canonical digest")


def input_digest(
    snapshot: DecisionSnapshot, resolution: PolicyResolution, registry_digest: str
) -> str:
    """Hash all bounded assessment/fact identities and exact policy selection."""
    if not isinstance(snapshot, DecisionSnapshot) or not isinstance(resolution, PolicyResolution):
        raise ValueError("invalid decision input")
    _valid_digest(registry_digest)
    return _hash(
        {
            "input_format_version": INPUT_FORMAT_VERSION,
            "assessment": asdict(snapshot.assessment),
            "evidence": [
                asdict(ref) for ref in sorted(snapshot.evidence, key=lambda ref: (ref.kind, ref.id))
            ],
            "resolution": asdict(resolution),
            "registry_digest": registry_digest,
        }
    )


def evaluation_key(input_digest: str, *, evaluator_version: int = EVALUATOR_VERSION) -> str:
    """Separate evaluator implementations without involving evaluation wall time."""
    _valid_digest(input_digest)
    if type(evaluator_version) is not int or evaluator_version < 1:
        raise ValueError("evaluator version must be a positive integer")
    return _hash(
        {
            "input_digest": input_digest,
            "evaluator_version": evaluator_version,
            "input_format_version": INPUT_FORMAT_VERSION,
        }
    )


def _utc_fields(values: dict[str, Any]) -> dict[str, Any]:
    # SQLite drops timezone metadata; its test-only stored timestamps are UTC.
    # PostgreSQL TIMESTAMPTZ already returns aware datetimes.
    return {
        key: value.replace(tzinfo=UTC)
        if isinstance(value, datetime) and value.tzinfo is None
        else value
        for key, value in values.items()
    }


async def load_snapshot(
    session: AsyncSession, incident_id: UUID, *, max_references: int = MAX_EVIDENCE_REFERENCES
) -> DecisionSnapshot:
    """Load a complete bounded snapshot or raise a distinct sanitized domain error."""
    if not isinstance(incident_id, UUID):
        raise ValueError("incident id must be a UUID")
    if type(max_references) is not int or not 1 <= max_references <= MAX_EVIDENCE_REFERENCES:
        raise ValueError("reference bound must be an integer between 1 and 1000")
    with session.no_autoflush:
        return await _load(session, incident_id, max_references)


async def _load(session: AsyncSession, incident_id: UUID, bound: int) -> DecisionSnapshot:
    assessment_row = (
        (
            await session.execute(
                select(
                    Incident.id.label("incident_id"),
                    Incident.device_id,
                    Incident.version.label("observed_version"),
                    Incident.status,
                    Incident.disposition,
                    Incident.severity,
                    Incident.risk_score,
                    Incident.confidence,
                    Incident.risk_calculation_version,
                    Incident.policy_id.label("promotion_policy_id"),
                    Incident.policy_version.label("promotion_policy_version"),
                    Incident.promotion_score_threshold,
                    Incident.promotion_confidence_threshold,
                    Incident.evidence_window_seconds,
                    Incident.first_evidence_at,
                    Incident.last_evidence_at,
                    Incident.closed_at,
                ).where(Incident.id == incident_id)
            )
        )
        .mappings()
        .one_or_none()
    )
    if assessment_row is None:
        raise IncidentNotFoundError("incident not found")
    try:
        assessment = IncidentAssessment(**_utc_fields(dict(assessment_row)))
    except ValueError:
        raise InvalidEvidenceGraphError("invalid incident assessment") from None

    memberships = (
        await session.execute(
            union_all(
                select(
                    literal("EVENT").label("kind"), incident_events.c.event_id.label("id")
                ).where(incident_events.c.incident_id == incident_id),
                select(literal("DETECTION"), incident_detections.c.detection_id).where(
                    incident_detections.c.incident_id == incident_id
                ),
                select(literal("CANDIDATE"), incident_correlation_candidates.c.candidate_id).where(
                    incident_correlation_candidates.c.incident_id == incident_id
                ),
            ).limit(bound + 1)
        )
    ).all()
    if len(memberships) > bound:
        raise EvidenceLimitExceededError("incident evidence reference limit exceeded")
    ids: dict[str, set[UUID]] = {kind: set() for kind in ("EVENT", "DETECTION", "CANDIDATE")}
    for kind, identifier in memberships:
        ids[kind].add(identifier)

    # Check JSON shape/length in the database before deserializing a potentially huge list.
    json_type = (
        func.json_typeof if session.get_bind().dialect.name == "postgresql" else func.json_type
    )
    lengths = (
        await session.execute(
            select(
                Detection.id,
                case(
                    (
                        json_type(Detection.evidence_event_ids) == "array",
                        func.json_array_length(Detection.evidence_event_ids),
                    ),
                    else_=-1,
                ),
            ).where(Detection.id.in_(ids["DETECTION"]))
        )
    ).all()
    for _, length in lengths:
        if length < 1:
            raise InvalidEvidenceGraphError("invalid detection evidence list")
        if length > bound:
            raise EvidenceLimitExceededError("detection evidence reference limit exceeded")

    projections: dict[str, Select[Any]] = {
        "EVENT": select(
            Event.id,
            Event.device_id,
            Event.schema_version,
            Event.timestamp,
            Event.event_type,
            Event.source,
            Event.severity_hint,
            Event.process_id,
            Event.process_boot_id,
            Event.process_start_time_ns,
        ).where(Event.id.in_(ids["EVENT"])),
        "DETECTION": select(
            Detection.id,
            Detection.device_id,
            Detection.source_event_id,
            Detection.rule_id,
            Detection.timestamp,
            Detection.severity,
            Detection.score_contribution,
        ).where(Detection.id.in_(ids["DETECTION"])),
        "CANDIDATE": select(
            CorrelationCandidate.id,
            CorrelationCandidate.device_id,
            CorrelationCandidate.strategy_id,
            CorrelationCandidate.start_timestamp,
            CorrelationCandidate.end_timestamp,
            CorrelationCandidate.confidence,
            CorrelationCandidate.aggregate_score,
        ).where(CorrelationCandidate.id.in_(ids["CANDIDATE"])),
    }
    facts: dict[str, dict[UUID, dict[str, Any]]] = {}
    for kind, statement in projections.items():
        rows = (await session.execute(statement.limit(bound + 1))).mappings().all()
        facts[kind] = {row["id"]: _utc_fields(dict(row)) for row in rows}
        if set(facts[kind]) != ids[kind] or any(
            row["device_id"] != assessment.device_id for row in rows
        ):
            raise InvalidEvidenceGraphError("missing or cross-device evidence")

    lists = (
        await session.execute(
            select(Detection.evidence_event_ids, Detection.id)
            .where(Detection.id.in_(ids["DETECTION"]))
            .limit(bound + 1)
        )
    ).all()
    detection_events: dict[UUID, set[UUID]] = {}
    for values, identifier in lists:
        try:
            event_ids = {UUID(value) for value in values if isinstance(value, str)}
        except ValueError:
            raise InvalidEvidenceGraphError("invalid detection evidence identity") from None
        if len(event_ids) != len(values) or not event_ids <= ids["EVENT"]:
            raise InvalidEvidenceGraphError("invalid detection evidence membership")
        source_id = facts["DETECTION"][identifier]["source_event_id"]
        if source_id not in ids["EVENT"]:
            raise InvalidEvidenceGraphError("missing detection source event")
        detection_events[identifier] = event_ids | {source_id}
        facts["DETECTION"][identifier]["evidence_event_ids"] = sorted(event_ids)

    candidate_events: dict[UUID, set[UUID]] = {identifier: set() for identifier in ids["CANDIDATE"]}
    candidate_detections: dict[UUID, set[UUID]] = {
        identifier: set() for identifier in ids["CANDIDATE"]
    }
    # At most bound² distinct edges can connect these bounded membership sets.
    # LIMIT guards corrupt graphs too; no unbounded relationship materialization.
    for table, column, members, target_kind in (
        (
            correlation_candidate_events,
            correlation_candidate_events.c.event_id,
            candidate_events,
            "EVENT",
        ),
        (
            correlation_candidate_detections,
            correlation_candidate_detections.c.detection_id,
            candidate_detections,
            "DETECTION",
        ),
    ):
        edges = (
            await session.execute(
                select(table.c.candidate_id, column)
                .where(table.c.candidate_id.in_(ids["CANDIDATE"]))
                .limit(bound * bound + 1)
            )
        ).all()
        if len(edges) > bound * bound:
            raise EvidenceLimitExceededError("candidate evidence edge limit exceeded")
        for candidate_id, member_id in edges:
            if member_id not in ids[target_kind]:
                raise InvalidEvidenceGraphError("candidate evidence outside incident membership")
            members[candidate_id].add(member_id)
    for identifier, fact in facts["CANDIDATE"].items():
        events, detections = candidate_events[identifier], candidate_detections[identifier]
        if (
            not events
            or not detections
            or any(not detection_events[det] <= events for det in detections)
        ):
            raise InvalidEvidenceGraphError("incomplete candidate source chain")
        fact["event_ids"], fact["detection_ids"] = sorted(events), sorted(detections)

    references = tuple(
        EvidenceRef(
            cast(EvidenceKind, kind),
            identifier,
            assessment.device_id,
            _hash({"kind": kind, **fact}),
        )
        for kind in sorted(facts)
        for identifier, fact in sorted(facts[kind].items())
    )
    return DecisionSnapshot(assessment, references)
