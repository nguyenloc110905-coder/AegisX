from datetime import timedelta
from uuid import UUID, uuid4

from aegisx_api.correlation.defaults import create_default_correlation_engine
from aegisx_api.correlation.strategies.host_attack_chain import HostAttackChainStrategy

from .factories import detection, event
from .test_process_listener_activity import DEVICE_ID, LISTENER_TIMESTAMP, PROCESS_TIMESTAMP


def _behavioral(
    rule_id: str,
    *,
    score: int,
    severity: str,
    timestamp=PROCESS_TIMESTAMP,
    event_id: UUID | None = None,
    detection_id: UUID | None = None,
    event_type: str = "process.started",
):
    source = event(
        event_type=event_type,
        device_id=DEVICE_ID,
        timestamp=timestamp,
        data={"pid": 4242, "name": "python"},
        event_id=event_id,
    )
    item = detection(
        rule_id=rule_id,
        source_event=source,
        score_contribution=score,
        detection_id=detection_id,
    )
    item.severity = severity
    return item


def test_single_medium_detection_does_not_create_candidate() -> None:
    evidence = (_behavioral("PRIVILEGE_ESCALATION_BINARY", score=25, severity="medium"),)
    assert HostAttackChainStrategy().evaluate(evidence, timedelta(minutes=5)) == ()


def test_single_high_detection_creates_medium_confidence_candidate() -> None:
    evidence = (_behavioral("EXECUTION_FROM_TMP", score=50, severity="high"),)
    results = HostAttackChainStrategy().evaluate(evidence, timedelta(minutes=5))
    assert len(results) == 1
    assert results[0].strategy_id == "HOST_ATTACK_CHAIN"
    assert results[0].confidence == "medium"
    assert results[0].aggregate_score == 50
    assert results[0].device_id == DEVICE_ID


def test_two_techniques_create_high_confidence_candidate() -> None:
    first = _behavioral("EXECUTION_FROM_TMP", score=50, severity="high")
    second = _behavioral(
        "BACKDOOR_PORT_LISTENER",
        score=70,
        severity="critical",
        timestamp=LISTENER_TIMESTAMP,
        event_type="network.listener_opened",
        event_id=uuid4(),
        detection_id=uuid4(),
    )
    results = HostAttackChainStrategy().evaluate((first, second), timedelta(minutes=5))
    assert len(results) == 1
    assert results[0].confidence == "high"
    assert results[0].aggregate_score == 100
    assert set(results[0].detection_ids) == {first.id, second.id}


def test_default_engine_uses_host_attack_chain() -> None:
    first = _behavioral("EXECUTION_FROM_TMP", score=50, severity="high")
    engine = create_default_correlation_engine()
    results = engine.evaluate((first,), (first,), timedelta(minutes=5))
    assert len(results) == 1
    assert results[0].strategy_id == "HOST_ATTACK_CHAIN"
