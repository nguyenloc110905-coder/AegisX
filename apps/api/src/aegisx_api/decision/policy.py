"""Deterministic, conservative policy artifacts; no response authority."""

from dataclasses import asdict, dataclass, field

from aegisx_api.decision.types import (
    CONFIDENCES,
    SEVERITIES,
    Confidence,
    DecisionResult,
    DecisionSnapshot,
    PolicyRef,
    Severity,
    _digest,
    _integer,
    _text,
)


@dataclass(frozen=True)
class PolicyThresholds:
    """Validated optional metadata; thresholds never confer execution authority."""

    minimum_severity: Severity | None = None
    maximum_severity: Severity | None = None
    minimum_risk: int | None = None
    maximum_risk: int | None = None
    minimum_confidence: Confidence | None = None
    maximum_confidence: Confidence | None = None

    def __post_init__(self) -> None:
        for risk in (self.minimum_risk, self.maximum_risk):
            if risk is not None:
                _integer(risk, "risk threshold", 0, 100)
        for severity in (self.minimum_severity, self.maximum_severity):
            if severity is not None and severity not in SEVERITIES:
                raise ValueError("invalid severity threshold")
        for confidence in (self.minimum_confidence, self.maximum_confidence):
            if confidence is not None and confidence not in CONFIDENCES:
                raise ValueError("invalid confidence threshold")
        if (
            self.minimum_risk is not None
            and self.maximum_risk is not None
            and self.minimum_risk > self.maximum_risk
        ):
            raise ValueError("inverted risk thresholds")
        if (
            self.minimum_severity is not None
            and self.maximum_severity is not None
            and SEVERITIES.index(self.minimum_severity) > SEVERITIES.index(self.maximum_severity)
        ):
            raise ValueError("inverted severity thresholds")
        if (
            self.minimum_confidence is not None
            and self.maximum_confidence is not None
            and CONFIDENCES.index(self.minimum_confidence)
            > CONFIDENCES.index(self.maximum_confidence)
        ):
            raise ValueError("inverted confidence thresholds")


@dataclass(frozen=True)
class DecisionPolicy:
    """Immutable human-review policy. Custom identities are useful for versioned fixtures.

    Optional thresholds are validated artifact metadata in this initial implementation;
    every valid active case still requires review, irrespective of risk or confidence.
    """

    policy_id: str
    policy_version: int
    description: str
    configuration: PolicyThresholds = field(default_factory=PolicyThresholds)

    def __post_init__(self) -> None:
        PolicyRef(self.policy_id, self.policy_version)
        _text(self.description, "description", 512)
        if not isinstance(self.configuration, PolicyThresholds):
            raise ValueError("invalid policy configuration")

    @property
    def ref(self) -> PolicyRef:
        return PolicyRef(self.policy_id, self.policy_version)

    @property
    def digest(self) -> str:
        return _digest(asdict(self))

    def evaluate(self, snapshot: DecisionSnapshot) -> DecisionResult:
        if not isinstance(snapshot, DecisionSnapshot):
            raise ValueError("invalid decision snapshot")
        if not snapshot.evidence:
            return DecisionResult(
                self.ref,
                self.ref,
                "BLOCKED",
                "NONE",
                ("MISSING_EVIDENCE",),
                ("The incident has no evidence references; evaluation is blocked.",),
                missing_evidence=("Incident-linked evidence is required.",),
            )
        case = snapshot.assessment
        facts = (f"Incident status: {case.status}.", f"Incident disposition: {case.disposition}.")
        if case.status == "RESOLVED" or case.disposition in ("BENIGN", "FALSE_POSITIVE"):
            return DecisionResult(
                self.ref,
                self.ref,
                "NO_SECURITY_ACTION",
                "NONE",
                ("NO_ACTION_CASE_STATE",),
                ("The incident state justifies no security action under this policy.",),
                supporting_facts=facts,
                benign_alternatives=("This recommendation does not establish endpoint safety.",),
            )
        return DecisionResult(
            self.ref,
            self.ref,
            "HUMAN_REVIEW",
            "MANUAL_REVIEW",
            ("HUMAN_REVIEW_REQUIRED",),
            ("An active incident requires human review; this policy cannot authorize execution.",),
            supporting_facts=facts,
            benign_alternatives=(
                "Observed behavior may have a legitimate operational explanation.",
            ),
            missing_evidence=("Authenticated approval and an executor are unavailable.",),
        )
