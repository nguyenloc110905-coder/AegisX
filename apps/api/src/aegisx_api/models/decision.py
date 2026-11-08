"""Append-only decision audit records and relational, restrictive evidence links.

Immutability is a service contract, not protection from a database administrator.
No authoritative evidence relationships or lifecycle semantics are changed here.
"""

from datetime import datetime
from typing import Any, cast
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Table,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from aegisx_api.db.base import Base
from aegisx_api.decision.types import (
    DecisionOutcome,
    DecisionResult,
    EvidenceRef,
    PolicyRef,
    RecommendedAction,
)


def _evidence_table(name: str, field: str, target: str) -> Table:
    return Table(
        name,
        Base.metadata,
        Column("evaluation_id", Uuid(), primary_key=True),
        Column(field, Uuid(), primary_key=True),
        Column("fact_digest", String(64), nullable=False),
        ForeignKeyConstraint(
            ["evaluation_id"],
            ["decision_evaluations.id"],
            name=f"fk_{name}_evaluation",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            [field], [f"{target}.id"], name=f"fk_{name}_evidence", ondelete="RESTRICT"
        ),
        CheckConstraint("length(fact_digest) = 64", name="valid_fact_digest"),
        Index(f"ix_{name}_{field}", field),
    )


decision_events = _evidence_table("decision_events", "event_id", "events")
decision_detections = _evidence_table("decision_detections", "detection_id", "detections")
decision_candidates = _evidence_table(
    "decision_candidates", "candidate_id", "correlation_candidates"
)


class DecisionEvaluation(Base):
    __tablename__ = "decision_evaluations"
    __allow_unmapped__ = True
    __table_args__ = (
        ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.id"],
            name="fk_decision_evaluations_incident",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["device_id"],
            ["devices.id"],
            name="fk_decision_evaluations_device",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("evaluation_key", name="uq_decision_evaluations_evaluation_key"),
        CheckConstraint("incident_version > 0", name="valid_incident_version"),
        CheckConstraint("requested_policy_version > 0", name="valid_requested_policy_version"),
        CheckConstraint(
            "length(requested_policy_id) BETWEEN 1 AND 128", name="valid_requested_policy_id"
        ),
        CheckConstraint(
            "evaluator_version > 0 AND input_format_version > 0", name="valid_format_versions"
        ),
        CheckConstraint(
            "length(input_digest) = 64 AND length(evaluation_key) = 64 "
            "AND length(registry_digest) = 64",
            name="valid_digests",
        ),
        CheckConstraint("length(actor_context) BETWEEN 1 AND 256", name="valid_actor_context"),
        CheckConstraint(
            "outcome IN ('NO_SECURITY_ACTION', 'HUMAN_REVIEW', 'BLOCKED')", name="valid_outcome"
        ),
        CheckConstraint(
            "(outcome = 'HUMAN_REVIEW' AND recommended_action = 'MANUAL_REVIEW') OR "
            "(outcome IN ('NO_SECURITY_ACTION', 'BLOCKED') AND recommended_action = 'NONE')",
            name="valid_recommended_action",
        ),
        CheckConstraint("execution_supported = false", name="execution_unsupported"),
        CheckConstraint(
            "(policy_id IS NULL AND policy_version IS NULL AND policy_snapshot IS NULL "
            "AND policy_digest IS NULL AND unresolved_reason IS NOT NULL "
            "AND unresolved_reason = 'UNKNOWN_POLICY' AND outcome = 'BLOCKED') OR "
            "(policy_id IS NOT NULL AND policy_version IS NOT NULL AND policy_snapshot IS NOT NULL "
            "AND policy_digest IS NOT NULL AND unresolved_reason IS NULL "
            "AND policy_id = requested_policy_id AND policy_version = requested_policy_version "
            "AND policy_version > 0 AND length(policy_digest) = 64)",
            name="valid_policy_resolution",
        ),
        Index("ix_decision_evaluations_incident_created", "incident_id", "created_at", "id"),
        Index("ix_decision_evaluations_device", "device_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column()
    device_id: Mapped[UUID] = mapped_column()
    incident_version: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    requested_policy_id: Mapped[str] = mapped_column(String(128))
    requested_policy_version: Mapped[int] = mapped_column(Integer)
    policy_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    policy_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    policy_snapshot: Mapped[dict[str, Any] | None] = mapped_column(
        JSON(none_as_null=True), nullable=True
    )
    policy_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    unresolved_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)
    registry_digest: Mapped[str] = mapped_column(String(64))
    evaluator_version: Mapped[int] = mapped_column(Integer)
    input_format_version: Mapped[int] = mapped_column(Integer)
    input_digest: Mapped[str] = mapped_column(String(64))
    evaluation_key: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(32))
    recommended_action: Mapped[str] = mapped_column(String(32))
    reason_codes: Mapped[list[str]] = mapped_column(JSON)
    reasons: Mapped[list[str]] = mapped_column(JSON)
    supporting_facts: Mapped[list[str]] = mapped_column(JSON)
    benign_alternatives: Mapped[list[str]] = mapped_column(JSON)
    missing_evidence: Mapped[list[str]] = mapped_column(JSON)
    execution_supported: Mapped[bool] = mapped_column(Boolean)
    assessment_snapshot: Mapped[dict[str, Any]] = mapped_column(JSON)
    actor_context: Mapped[str] = mapped_column(String(256))
    _evidence_refs: tuple[EvidenceRef, ...] = ()

    @property
    def evidence_refs(self) -> tuple[EvidenceRef, ...]:
        """Bounded detached references, populated by DecisionService.get."""
        return self._evidence_refs

    @property
    def event_ids(self) -> tuple[UUID, ...]:
        return tuple(ref.id for ref in self.evidence_refs if ref.kind == "EVENT")

    @property
    def detection_ids(self) -> tuple[UUID, ...]:
        return tuple(ref.id for ref in self.evidence_refs if ref.kind == "DETECTION")

    @property
    def candidate_ids(self) -> tuple[UUID, ...]:
        return tuple(ref.id for ref in self.evidence_refs if ref.kind == "CANDIDATE")

    @property
    def result(self) -> DecisionResult:
        resolved = None
        if self.policy_id is not None and self.policy_version is not None:
            resolved = PolicyRef(self.policy_id, self.policy_version)
        return DecisionResult(
            requested_policy=PolicyRef(self.requested_policy_id, self.requested_policy_version),
            resolved_policy=resolved,
            outcome=cast(DecisionOutcome, self.outcome),
            recommended_action=cast(RecommendedAction, self.recommended_action),
            reason_codes=tuple(self.reason_codes),
            reasons=tuple(self.reasons),
            supporting_facts=tuple(self.supporting_facts),
            benign_alternatives=tuple(self.benign_alternatives),
            missing_evidence=tuple(self.missing_evidence),
            execution_supported=False,
        )
