"""Immutable, bounded facts shared by the pure decision and audit layers."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Literal
from uuid import UUID

if TYPE_CHECKING:
    from aegisx_api.decision.policy import DecisionPolicy

type IncidentStatus = Literal["OPEN", "INVESTIGATING", "RESOLVED"]
type IncidentDisposition = Literal["UNDETERMINED", "BENIGN", "FALSE_POSITIVE", "CONFIRMED_THREAT"]
type Severity = Literal["informational", "low", "medium", "high", "critical"]
type Confidence = Literal["low", "medium", "high"]
type EvidenceKind = Literal["EVENT", "DETECTION", "CANDIDATE"]
type DecisionOutcome = Literal["NO_SECURITY_ACTION", "HUMAN_REVIEW", "BLOCKED"]
type RecommendedAction = Literal["NONE", "MANUAL_REVIEW"]
type UnresolvedReason = Literal["UNKNOWN_POLICY"]

SEVERITIES: tuple[Severity, ...] = ("informational", "low", "medium", "high", "critical")
CONFIDENCES: tuple[Confidence, ...] = ("low", "medium", "high")
MAX_EVIDENCE_REFERENCES = 1000
EVALUATOR_VERSION = 1
INPUT_FORMAT_VERSION = 1


def _integer(value: int, name: str, lower: int, upper: int | None = None) -> None:
    if type(value) is not int or value < lower or (upper is not None and value > upper):
        raise ValueError(f"invalid {name}")


def _text(value: str, name: str, maximum: int = 128) -> None:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > maximum
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise ValueError(f"invalid {name}")


def _uuid(value: UUID, name: str) -> None:
    if not isinstance(value, UUID):
        raise ValueError(f"invalid {name}")


def _hex_digest(value: str) -> None:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("invalid digest")


def _digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    ).hexdigest()


def _aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError(f"invalid timezone-aware {name}")


@dataclass(frozen=True)
class PolicyRef:
    policy_id: str
    policy_version: int

    def __post_init__(self) -> None:
        _text(self.policy_id, "policy_id")
        _integer(self.policy_version, "policy_version", 1)


@dataclass(frozen=True)
class EvidenceRef:
    kind: EvidenceKind
    id: UUID
    device_id: UUID
    fact_digest: str

    def __post_init__(self) -> None:
        if self.kind not in ("EVENT", "DETECTION", "CANDIDATE"):
            raise ValueError("invalid evidence kind")
        _uuid(self.id, "evidence id")
        _uuid(self.device_id, "device id")
        _hex_digest(self.fact_digest)


@dataclass(frozen=True)
class IncidentAssessment:
    incident_id: UUID
    device_id: UUID
    observed_version: int
    status: IncidentStatus
    disposition: IncidentDisposition
    severity: Severity
    risk_score: int
    confidence: Confidence
    risk_calculation_version: int
    promotion_policy_id: str
    promotion_policy_version: int
    promotion_score_threshold: int
    promotion_confidence_threshold: Confidence
    evidence_window_seconds: int
    first_evidence_at: datetime
    last_evidence_at: datetime
    closed_at: datetime | None = None

    def __post_init__(self) -> None:
        _uuid(self.incident_id, "incident id")
        _uuid(self.device_id, "device id")
        _integer(self.observed_version, "observed version", 1)
        _integer(self.risk_score, "risk score", 0, 100)
        _integer(self.risk_calculation_version, "risk calculation version", 1)
        PolicyRef(self.promotion_policy_id, self.promotion_policy_version)
        _integer(self.promotion_score_threshold, "promotion score threshold", 0, 100)
        _integer(self.evidence_window_seconds, "evidence window seconds", 1, 86400)
        if self.status not in ("OPEN", "INVESTIGATING", "RESOLVED"):
            raise ValueError("invalid incident status")
        if self.disposition not in ("UNDETERMINED", "BENIGN", "FALSE_POSITIVE", "CONFIRMED_THREAT"):
            raise ValueError("invalid incident disposition")
        if self.severity not in SEVERITIES:
            raise ValueError("invalid severity")
        if self.confidence not in ("medium", "high"):
            raise ValueError("invalid incident confidence")
        if self.promotion_confidence_threshold not in ("medium", "high"):
            raise ValueError("invalid promotion confidence threshold")
        _aware(self.first_evidence_at, "first evidence time")
        _aware(self.last_evidence_at, "last evidence time")
        if self.last_evidence_at < self.first_evidence_at:
            raise ValueError("invalid evidence time bounds")
        if self.closed_at is not None:
            _aware(self.closed_at, "closed time")
        if (self.status == "RESOLVED") != (self.closed_at is not None):
            raise ValueError("inconsistent incident closure")
        if self.status == "RESOLVED" and self.disposition == "UNDETERMINED":
            raise ValueError("resolved incident needs a disposition")


@dataclass(frozen=True)
class DecisionSnapshot:
    assessment: IncidentAssessment
    evidence: tuple[EvidenceRef, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.assessment, IncidentAssessment):
            raise ValueError("invalid assessment")
        if not isinstance(self.evidence, tuple):
            raise ValueError("evidence must be an immutable tuple")
        if len(self.evidence) > MAX_EVIDENCE_REFERENCES:
            raise ValueError("evidence exceeds 1000 reference limit")
        seen: set[tuple[EvidenceKind, UUID]] = set()
        for ref in self.evidence:
            if not isinstance(ref, EvidenceRef):
                raise ValueError("invalid evidence reference")
            if ref.device_id != self.assessment.device_id:
                raise ValueError("cross-device evidence")
            key = (ref.kind, ref.id)
            if key in seen:
                raise ValueError("duplicate evidence reference")
            seen.add(key)


@dataclass(frozen=True)
class PolicyResolution:
    requested: PolicyRef
    policy: DecisionPolicy | None
    unresolved_reason: UnresolvedReason | None
    registry_digest: str

    def __post_init__(self) -> None:
        from aegisx_api.decision.policy import DecisionPolicy

        if not isinstance(self.requested, PolicyRef):
            raise ValueError("invalid requested policy")
        _hex_digest(self.registry_digest)
        if self.policy is None:
            if self.unresolved_reason != "UNKNOWN_POLICY":
                raise ValueError("unresolved policy needs an explicit reason")
        elif (
            not isinstance(self.policy, DecisionPolicy)
            or self.policy.ref != self.requested
            or self.unresolved_reason is not None
        ):
            raise ValueError("inconsistent policy resolution")


@dataclass(frozen=True)
class DecisionResult:
    requested_policy: PolicyRef
    resolved_policy: PolicyRef | None
    outcome: DecisionOutcome
    recommended_action: RecommendedAction
    reason_codes: tuple[str, ...]
    reasons: tuple[str, ...]
    supporting_facts: tuple[str, ...] = ()
    benign_alternatives: tuple[str, ...] = ()
    missing_evidence: tuple[str, ...] = ()
    execution_supported: Literal[False] = False

    def __post_init__(self) -> None:
        if not isinstance(self.requested_policy, PolicyRef):
            raise ValueError("invalid requested policy")
        if self.resolved_policy is not None and self.resolved_policy != self.requested_policy:
            raise ValueError("inconsistent resolved policy")
        if self.execution_supported is not False:
            raise ValueError("execution is unsupported")
        if self.outcome not in ("NO_SECURITY_ACTION", "HUMAN_REVIEW", "BLOCKED"):
            raise ValueError("invalid decision outcome")
        expected = "MANUAL_REVIEW" if self.outcome == "HUMAN_REVIEW" else "NONE"
        if self.recommended_action != expected:
            raise ValueError("inconsistent recommended action")
        if self.outcome != "BLOCKED" and self.resolved_policy is None:
            raise ValueError("non-blocked result needs a resolved policy")
        for name in (
            "reason_codes",
            "reasons",
            "supporting_facts",
            "benign_alternatives",
            "missing_evidence",
        ):
            values = getattr(self, name)
            if not isinstance(values, tuple) or len(values) > 16:
                raise ValueError(f"invalid {name}")
            for value in values:
                _text(value, name, 512)
        if not self.reason_codes or len(self.reason_codes) != len(self.reasons):
            raise ValueError("decision requires paired reason codes and reasons")


@dataclass(frozen=True)
class EvaluationReceipt:
    evaluation_id: UUID
    reused: bool
    result: DecisionResult

    def __post_init__(self) -> None:
        _uuid(self.evaluation_id, "evaluation id")
        if type(self.reused) is not bool or not isinstance(self.result, DecisionResult):
            raise ValueError("invalid evaluation receipt")
