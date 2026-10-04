from datetime import UTC, datetime, timedelta
from uuid import UUID

from aegisx_api.correlation.strategies.process_listener_activity import (
    ProcessListenerActivityStrategy,
)
from aegisx_api.correlation.types import CorrelationEvidence

from .factories import detection, event

DEVICE_ID = UUID("11111111-1111-1111-1111-111111111111")
OTHER_DEVICE_ID = UUID("22222222-2222-2222-2222-222222222222")
PROCESS_EVENT_ID = UUID("33333333-3333-3333-3333-333333333333")
LISTENER_EVENT_ID = UUID("44444444-4444-4444-4444-444444444444")
LISTENER_DETECTION_ID = UUID("66666666-6666-6666-6666-666666666666")
PROCESS_TIMESTAMP = datetime(2026, 9, 3, 1, 0, tzinfo=UTC)
LISTENER_TIMESTAMP = datetime(2026, 9, 3, 1, 2, tzinfo=UTC)
STARTED_AT = "2026-09-03T01:00:00+00:00"
WINDOW = timedelta(minutes=5)


def process_event(
    *,
    device_id: UUID = DEVICE_ID,
    pid: int = 4242,
    timestamp: datetime = PROCESS_TIMESTAMP,
    started_at: object = STARTED_AT,
    event_id: UUID = PROCESS_EVENT_ID,
    boot_id: UUID | None = None,
    process_start_time_ns: int | None = None,
):
    source = event(
        event_type="process.started",
        device_id=device_id,
        event_id=event_id,
        timestamp=timestamp,
        data={"pid": pid, "started_at": started_at},
    )
    source.process_boot_id = boot_id
    source.process_start_time_ns = process_start_time_ns
    return source


def listener_detection(
    *,
    device_id: UUID = DEVICE_ID,
    pid: int = 4242,
    timestamp: datetime = LISTENER_TIMESTAMP,
    event_id: UUID = LISTENER_EVENT_ID,
    detection_id: UUID = LISTENER_DETECTION_ID,
    score_contribution: int = 5,
    event_type: str = "network.listener_opened",
    rule_id: str = "LISTENER_OPENED",
):
    return detection(
        rule_id=rule_id,
        source_event=event(
            event_type=event_type,
            device_id=device_id,
            event_id=event_id,
            timestamp=timestamp,
            data={"pid": pid},
        ),
        score_contribution=score_contribution,
        detection_id=detection_id,
    )


def evaluate(*processes, listeners=None):
    resolved_listeners = (listener_detection(),) if listeners is None else listeners
    return ProcessListenerActivityStrategy().evaluate(
        CorrelationEvidence(detections=tuple(resolved_listeners), events=tuple(processes)),
        WINDOW,
    )


def test_correlates_listener_detection_with_authoritative_process_event() -> None:
    result = evaluate(process_event())

    assert len(result) == 1
    candidate = result[0]
    assert candidate.device_id == DEVICE_ID
    assert candidate.strategy_id == "PROCESS_LISTENER_ACTIVITY"
    assert candidate.start_timestamp == PROCESS_TIMESTAMP
    assert candidate.end_timestamp == LISTENER_TIMESTAMP
    assert candidate.confidence == "low"
    assert candidate.aggregate_score == 5
    assert candidate.correlation_key == (
        "61c50a3510e881696424af7566716fc7aed3113a0f6786294bbb066c0eb92c37"
    )
    assert candidate.detection_ids == (LISTENER_DETECTION_ID,)
    assert candidate.event_ids == (PROCESS_EVENT_ID, LISTENER_EVENT_ID)


def test_kernel_identity_is_stable_and_distinguishes_pid_reuse() -> None:
    boot_id = UUID("77777777-7777-7777-7777-777777777777")
    first = process_event(boot_id=boot_id, process_start_time_ns=100)
    equivalent = process_event(
        event_id=UUID("88888888-8888-8888-8888-888888888888"),
        boot_id=boot_id,
        process_start_time_ns=100,
    )
    reused = process_event(
        event_id=UUID("99999999-9999-9999-9999-999999999999"),
        timestamp=PROCESS_TIMESTAMP + timedelta(minutes=1),
        boot_id=boot_id,
        process_start_time_ns=200,
    )

    assert len(evaluate(first, equivalent)) == 1
    assert evaluate(first, reused) == ()


def test_returns_no_result_for_different_device_pid_or_snapshot_only_listener() -> None:
    assert (
        evaluate(process_event(), listeners=(listener_detection(device_id=OTHER_DEVICE_ID),)) == ()
    )
    assert evaluate(process_event(), listeners=(listener_detection(pid=4040),)) == ()
    observed = listener_detection(
        event_type="network.listener_observed",
        rule_id="LISTENER_OBSERVED",
    )
    assert evaluate(process_event(), listeners=(observed,)) == ()


def test_requires_process_before_listener_inside_inclusive_window() -> None:
    assert (
        evaluate(
            process_event(timestamp=LISTENER_TIMESTAMP + timedelta(microseconds=1)),
        )
        == ()
    )
    assert (
        evaluate(
            process_event(timestamp=LISTENER_TIMESTAMP - WINDOW - timedelta(microseconds=1)),
        )
        == ()
    )
    assert len(evaluate(process_event(timestamp=LISTENER_TIMESTAMP - WINDOW))) == 1


def test_legacy_process_identity_requires_valid_aware_started_at() -> None:
    assert evaluate(process_event(started_at=None)) == ()
    assert evaluate(process_event(started_at="not-a-timestamp")) == ()
    assert evaluate(process_event(started_at="2026-09-03T01:00:00")) == ()


def test_multiple_distinct_eligible_identities_are_ambiguous() -> None:
    later = process_event(
        timestamp=PROCESS_TIMESTAMP + timedelta(minutes=1),
        started_at="2026-09-03T01:01:00+00:00",
        event_id=UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
    )

    assert evaluate(process_event(), later) == ()


def test_old_pid_reuse_outside_window_is_not_a_conflict() -> None:
    old = process_event(
        timestamp=LISTENER_TIMESTAMP - WINDOW - timedelta(microseconds=1),
        started_at="2026-09-03T00:00:00+00:00",
        event_id=UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
    )

    result = evaluate(old, process_event())

    assert len(result) == 1
    assert result[0].event_ids == (PROCESS_EVENT_ID, LISTENER_EVENT_ID)


def test_repeated_listeners_collapse_to_one_candidate_for_process_incarnation() -> None:
    repeated = listener_detection(
        timestamp=LISTENER_TIMESTAMP + timedelta(seconds=10),
        event_id=UUID("cccccccc-cccc-cccc-cccc-cccccccccccc"),
        detection_id=UUID("dddddddd-dddd-dddd-dddd-dddddddddddd"),
    )

    result = evaluate(process_event(), listeners=(listener_detection(), repeated))

    assert len(result) == 1
    assert result[0].end_timestamp == LISTENER_TIMESTAMP
    assert result[0].aggregate_score == 5
