"""Non-executing, deterministic incident decision foundation."""

from aegisx_api.decision.defaults import create_default_decision_engine
from aegisx_api.decision.engine import DecisionEngine
from aegisx_api.decision.policy import DecisionPolicy, PolicyThresholds
from aegisx_api.decision.registry import DecisionPolicyRegistry
from aegisx_api.decision.types import (
    EVALUATOR_VERSION,
    INPUT_FORMAT_VERSION,
    MAX_EVIDENCE_REFERENCES,
    Confidence,
    DecisionOutcome,
    DecisionResult,
    DecisionSnapshot,
    EvaluationReceipt,
    EvidenceKind,
    EvidenceRef,
    IncidentAssessment,
    IncidentDisposition,
    IncidentStatus,
    PolicyRef,
    PolicyResolution,
    RecommendedAction,
    Severity,
)

__all__ = [
    "EVALUATOR_VERSION",
    "INPUT_FORMAT_VERSION",
    "MAX_EVIDENCE_REFERENCES",
    "Confidence",
    "DecisionEngine",
    "DecisionOutcome",
    "DecisionPolicy",
    "DecisionPolicyRegistry",
    "DecisionResult",
    "DecisionSnapshot",
    "EvaluationReceipt",
    "EvidenceKind",
    "EvidenceRef",
    "IncidentAssessment",
    "IncidentDisposition",
    "IncidentStatus",
    "PolicyRef",
    "PolicyResolution",
    "PolicyThresholds",
    "RecommendedAction",
    "Severity",
    "create_default_decision_engine",
]
