"""Pure decision contracts: no database, clock or response executor."""

from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime
from uuid import UUID

import pytest


def assessment(**changes):
    from aegisx_api.decision import IncidentAssessment

    fields = dict(
        incident_id=UUID(int=1),
        device_id=UUID(int=2),
        observed_version=1,
        status="OPEN",
        disposition="UNDETERMINED",
        severity="low",
        risk_score=20,
        confidence="medium",
        risk_calculation_version=1,
        promotion_policy_id="TEST_ONLY",
        promotion_policy_version=1,
        promotion_score_threshold=0,
        promotion_confidence_threshold="medium",
        evidence_window_seconds=60,
        first_evidence_at=datetime(2026, 1, 1, tzinfo=UTC),
        last_evidence_at=datetime(2026, 1, 1, tzinfo=UTC),
        closed_at=None,
    )
    fields.update(changes)
    return IncidentAssessment(**fields)


def snapshot(**changes):
    from aegisx_api.decision import DecisionSnapshot, EvidenceRef

    return DecisionSnapshot(
        assessment(**changes), (EvidenceRef("EVENT", UUID(int=3), UUID(int=2), "a" * 64),)
    )


@pytest.mark.parametrize(
    "changes,outcome,action",
    [
        ({}, "HUMAN_REVIEW", "MANUAL_REVIEW"),
        ({"status": "INVESTIGATING"}, "HUMAN_REVIEW", "MANUAL_REVIEW"),
        ({"disposition": "CONFIRMED_THREAT"}, "HUMAN_REVIEW", "MANUAL_REVIEW"),
        ({"disposition": "BENIGN"}, "NO_SECURITY_ACTION", "NONE"),
        ({"disposition": "FALSE_POSITIVE"}, "NO_SECURITY_ACTION", "NONE"),
        (
            {
                "status": "RESOLVED",
                "disposition": "CONFIRMED_THREAT",
                "closed_at": datetime(2026, 1, 2, tzinfo=UTC),
            },
            "NO_SECURITY_ACTION",
            "NONE",
        ),
    ],
)
def test_case_state_only_recommends_review_or_no_action(changes, outcome, action):
    from aegisx_api.decision import PolicyRef, create_default_decision_engine

    engine = create_default_decision_engine()
    facts = snapshot(**changes)
    result = engine.evaluate(facts, engine.registry.resolve(PolicyRef("HUMAN_REVIEW_ONLY", 1)))
    assert result.outcome == outcome
    assert result.recommended_action == action
    assert result.execution_supported is False
    assert result.reason_codes and result.reasons
    assert facts == snapshot(**changes)


def test_unknown_policy_blocks_without_claiming_resolution():
    from aegisx_api.decision import PolicyRef, create_default_decision_engine

    engine = create_default_decision_engine()
    requested = PolicyRef("UNKNOWN", 9)
    resolution = engine.registry.resolve(requested)
    result = engine.evaluate(snapshot(), resolution)
    assert resolution.policy is None
    assert resolution.unresolved_reason == "UNKNOWN_POLICY"
    assert result.requested_policy == requested
    assert result.resolved_policy is None
    assert result.outcome == "BLOCKED"
    assert result.recommended_action == "NONE"
    assert result.execution_supported is False


def test_registry_rejects_duplicate_and_ambiguous_policy_keys():
    from aegisx_api.decision import DecisionPolicy, DecisionPolicyRegistry

    policy = DecisionPolicy("TEST_ONLY", 1, "Test policy")
    with pytest.raises(ValueError, match="duplicate"):
        DecisionPolicyRegistry((policy, policy))
    # An omitted/loosely typed version must never select the first registered match.
    from aegisx_api.decision import PolicyRef

    with pytest.raises(ValueError):
        PolicyRef("TEST_ONLY", None)


@pytest.mark.parametrize("risk", [0, 100])
def test_threshold_endpoints_are_valid(risk):
    from aegisx_api.decision import PolicyThresholds

    assert PolicyThresholds(minimum_risk=risk, maximum_risk=risk).minimum_risk == risk


@pytest.mark.parametrize("risk", [-1, 101, True, "30"])
def test_thresholds_reject_out_of_range_or_coerced_numbers(risk):
    from aegisx_api.decision import PolicyThresholds

    with pytest.raises(ValueError):
        PolicyThresholds(minimum_risk=risk)


@pytest.mark.parametrize(
    "changes",
    [
        {"minimum_risk": 80, "maximum_risk": 20},
        {"minimum_severity": "critical", "maximum_severity": "low"},
        {"minimum_confidence": "high", "maximum_confidence": "medium"},
        {"minimum_severity": "unknown"},
        {"minimum_confidence": True},
    ],
)
def test_thresholds_reject_inconsistent_order_or_vocabulary(changes):
    from aegisx_api.decision import PolicyThresholds

    with pytest.raises(ValueError):
        PolicyThresholds(**changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"observed_version": True},
        {"observed_version": 0},
        {"risk_score": "20"},
        {"risk_score": -1},
        {"confidence": "low"},
        {"severity": "unknown"},
        {"risk_calculation_version": 0},
        {"promotion_policy_version": False},
        {"promotion_score_threshold": 101},
        {"promotion_confidence_threshold": "low"},
        {"evidence_window_seconds": 0},
        {"status": "MISSING"},
        {"status": "RESOLVED"},
        {"closed_at": datetime(2026, 1, 2, tzinfo=UTC)},
        {"first_evidence_at": datetime(2026, 1, 2, tzinfo=UTC)},
        {"last_evidence_at": datetime(2026, 1, 1)},
        {"incident_id": "not-a-uuid"},
    ],
)
def test_invalid_assessment_is_rejected_before_evaluation(changes):
    with pytest.raises(ValueError):
        assessment(**changes)


def test_snapshot_rejects_cross_device_duplicate_and_excess_evidence():
    from aegisx_api.decision import DecisionSnapshot, EvidenceRef

    ref = EvidenceRef("EVENT", UUID(int=3), UUID(int=2), "a" * 64)
    with pytest.raises(ValueError, match="device"):
        DecisionSnapshot(assessment(), (replace(ref, device_id=UUID(int=9)),))
    with pytest.raises(ValueError, match="duplicate"):
        DecisionSnapshot(assessment(), (ref, ref))
    refs = tuple(replace(ref, id=UUID(int=index + 10)) for index in range(1001))
    with pytest.raises(ValueError, match="1000"):
        DecisionSnapshot(assessment(), refs)
    assert len(DecisionSnapshot(assessment(), refs[:1000]).evidence) == 1000


def test_incomplete_evidence_blocks_even_confirmed_threat():
    from aegisx_api.decision import DecisionSnapshot, PolicyRef, create_default_decision_engine

    engine = create_default_decision_engine()
    result = engine.evaluate(
        DecisionSnapshot(assessment(disposition="CONFIRMED_THREAT"), ()),
        engine.registry.resolve(PolicyRef("HUMAN_REVIEW_ONLY", 1)),
    )
    assert result.outcome == "BLOCKED"
    assert result.recommended_action == "NONE"
    assert result.execution_supported is False


def test_policy_artifacts_are_immutable_and_digest_covers_configuration():
    from aegisx_api.decision import DecisionPolicy, DecisionPolicyRegistry, PolicyThresholds

    policy = DecisionPolicy("TEST_ONLY", 1, "Test policy")
    changed = replace(policy, configuration=PolicyThresholds(minimum_risk=30))
    assert policy.digest != changed.digest
    assert DecisionPolicyRegistry((policy,)).digest != DecisionPolicyRegistry((changed,)).digest
    with pytest.raises(FrozenInstanceError):
        policy.policy_version = 2
    with pytest.raises(FrozenInstanceError):
        policy.configuration.minimum_risk = 5
    with pytest.raises(FrozenInstanceError):
        DecisionPolicyRegistry((policy,)).policies = ()


def test_registry_digest_is_order_independent_and_engine_registry_is_read_only():
    from aegisx_api.decision import DecisionEngine, DecisionPolicy, DecisionPolicyRegistry

    first = DecisionPolicy("TEST_A", 1, "First")
    second = DecisionPolicy("TEST_B", 1, "Second")
    registry = DecisionPolicyRegistry((first, second))
    assert registry.digest == DecisionPolicyRegistry((second, first)).digest
    with pytest.raises(FrozenInstanceError):
        DecisionEngine(registry).registry = DecisionPolicyRegistry(())


def test_engine_rejects_resolution_from_different_registry():
    from aegisx_api.decision import (
        DecisionEngine,
        DecisionPolicy,
        DecisionPolicyRegistry,
        PolicyRef,
        create_default_decision_engine,
    )

    engine = create_default_decision_engine()
    other = DecisionEngine(DecisionPolicyRegistry((DecisionPolicy("TEST_ONLY", 1, "Other"),)))
    result = engine.evaluate(snapshot(), other.registry.resolve(PolicyRef("TEST_ONLY", 1)))
    assert result.outcome == "BLOCKED"
    assert result.resolved_policy is None


def test_result_cannot_claim_execution_or_inconsistent_action():
    from aegisx_api.decision import DecisionResult, PolicyRef

    fields = dict(
        requested_policy=PolicyRef("TEST_ONLY", 1),
        resolved_policy=None,
        outcome="BLOCKED",
        recommended_action="NONE",
        reason_codes=("UNKNOWN_POLICY",),
        reasons=("Policy is unavailable.",),
    )
    with pytest.raises(ValueError):
        DecisionResult(**fields, execution_supported=True)
    with pytest.raises(ValueError):
        DecisionResult(**{**fields, "recommended_action": "MANUAL_REVIEW"})


@pytest.mark.parametrize(
    "changes",
    [
        {"kind": "FILE"},
        {"id": "not-a-uuid"},
        {"device_id": None},
        {"fact_digest": "a" * 63},
        {"fact_digest": "G" * 64},
    ],
)
def test_malformed_evidence_cannot_enter_a_snapshot(changes):
    from aegisx_api.decision import EvidenceRef

    fields = dict(kind="EVENT", id=UUID(int=3), device_id=UUID(int=2), fact_digest="a" * 64)
    with pytest.raises(ValueError):
        EvidenceRef(**{**fields, **changes})


@pytest.mark.parametrize(
    "policy_id,version", [("", 1), ("bad\nname", 1), ("X", True), ("X", 0), ("X", "1")]
)
def test_policy_selection_requires_bounded_identity_and_strict_version(policy_id, version):
    from aegisx_api.decision import PolicyRef

    with pytest.raises(ValueError):
        PolicyRef(policy_id, version)


def test_resolutions_reject_fabricated_or_inconsistent_policy_identity():
    from aegisx_api.decision import DecisionPolicy, PolicyRef, PolicyResolution

    requested = PolicyRef("TEST_ONLY", 1)
    policy = DecisionPolicy("OTHER", 1, "Other policy")
    with pytest.raises(ValueError):
        PolicyResolution(requested, policy, None, "a" * 64)
    with pytest.raises(ValueError):
        PolicyResolution(requested, None, None, "a" * 64)
    with pytest.raises(ValueError):
        PolicyResolution(requested, None, "UNKNOWN_POLICY", "invalid")


def test_mutable_containers_are_not_retained_in_contracts():
    from aegisx_api.decision import DecisionPolicy, DecisionPolicyRegistry, DecisionSnapshot

    with pytest.raises(ValueError):
        DecisionSnapshot(assessment(), [])
    with pytest.raises(ValueError):
        DecisionPolicyRegistry([])
    with pytest.raises(ValueError):
        DecisionPolicy("TEST_ONLY", 1, "Test policy", {})


def test_receipts_require_uuid_boolean_and_valid_result():
    from aegisx_api.decision import EvaluationReceipt, PolicyRef, create_default_decision_engine

    engine = create_default_decision_engine()
    result = engine.evaluate(snapshot(), engine.registry.resolve(PolicyRef("HUMAN_REVIEW_ONLY", 1)))
    receipt = EvaluationReceipt(UUID(int=7), False, result)
    assert receipt.result.outcome == "HUMAN_REVIEW"
    with pytest.raises(ValueError):
        replace(receipt, reused=1)
    with pytest.raises(ValueError):
        replace(receipt, evaluation_id="not-a-uuid")
    with pytest.raises(ValueError):
        replace(receipt, result=None)


def test_decision_is_repeatable_and_keeps_explanations_bounded():
    from aegisx_api.decision import DecisionResult, PolicyRef, create_default_decision_engine

    engine = create_default_decision_engine()
    facts = snapshot()
    resolution = engine.registry.resolve(PolicyRef("HUMAN_REVIEW_ONLY", 1))
    result = engine.evaluate(facts, resolution)
    assert result == engine.evaluate(facts, resolution)
    for changes in (
        {"reasons": ["Mutable explanation"]},
        {"reasons": ("x" * 513,)},
        {"reason_codes": ()},
        {"reasons": ("control\x1bcharacters",)},
        {"outcome": "EXECUTE"},
        {"resolved_policy": None},
    ):
        with pytest.raises(ValueError):
            DecisionResult(**{**result.__dict__, **changes})
