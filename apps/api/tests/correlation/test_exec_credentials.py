# ruff: noqa: S108 -- synthetic paths, no file operations
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from detection.test_credentials import credential_event
from detection.test_execution import execution

from aegisx_api.correlation.defaults import create_default_correlation_engine
from aegisx_api.correlation.types import CorrelationEvidence

from .factories import detection


def pair():
    first = execution("/tmp/owned-tool")
    first.timestamp = datetime(2026, 11, 3, tzinfo=UTC)
    first.data["kernel_event_time_ns"] = 2_000_000_000
    last = credential_event()
    last.device_id = first.device_id
    last.timestamp = first.timestamp + timedelta(seconds=1)
    last.data.update(
        boot_id=first.data["boot_id"],
        pid=42,
        tid=42,
        process_start_time_ns=1000,
        task_start_time_ns=1000,
        kernel_entry_time_ns=3_000_000_000,
        kernel_event_time_ns=3_000_000_100,
    )
    return (
        detection(rule_id="EXEC_TEMP_PATH", source_event=first, score_contribution=10),
        detection(
            rule_id="EFFECTIVE_UID_ZERO_TRANSITION", source_event=last, score_contribution=10
        ),
    )


def evaluate(items, window=timedelta(seconds=300)):
    return create_default_correlation_engine().evaluate(
        items, CorrelationEvidence(tuple(items), tuple(item.source_event for item in items)), window
    )


def test_exact_leader_sequence_returns_low_confidence_traceable_pair() -> None:
    first, last = pair()
    (result,) = evaluate((first, last))
    assert result.strategy_id == "EXEC_CONTEXT_THEN_EUID_ZERO"
    assert (result.confidence, result.aggregate_score) == ("low", 20)
    assert result.detection_ids == (first.id, last.id)
    assert result.event_ids == (first.source_event_id, last.source_event_id)
    assert result.device_id == first.device_id
    assert (result.start_timestamp, result.end_timestamp) == (first.timestamp, last.timestamp)
    assert "not proof" in result.reason
    assert "authorization unknown" in result.reason


def test_reversed_input_and_repetition_keep_one_stable_candidate_without_inflation() -> None:
    first, last = pair()
    normal = evaluate((first, last))
    assert len(normal) == 1
    assert evaluate((last, first, first, last)) == normal


@pytest.mark.parametrize(
    "delta_ns,matching", [(0, True), (300_000_000_000, True), (300_000_000_001, False), (-1, False)]
)
def test_inclusive_kernel_entry_window_not_float_or_completion_time(delta_ns, matching) -> None:
    first, last = pair()
    last.source_event.data["kernel_entry_time_ns"] = 2_000_000_000 + delta_ns
    last.source_event.data["kernel_event_time_ns"] = 900_000_000_000
    assert bool(evaluate((first, last))) is matching


@pytest.mark.parametrize(
    "field,value",
    [
        ("boot_id", "00000000-0000-0000-0000-000000000001"),
        ("pid", 99),
        ("process_start_time_ns", 1001),
        ("tid", 43),
        ("task_start_time_ns", 1001),
        ("pid", True),
        ("kernel_entry_time_ns", "3000000000"),
    ],
)
def test_distinct_or_malformed_task_identity_cannot_correlate(field, value) -> None:
    first, last = pair()
    last.source_event.data[field] = value
    assert evaluate((first, last)) == ()


@pytest.mark.parametrize(
    "change",
    [
        "device",
        "source",
        "rule",
        "event_ref",
        "wall_clock",
        "namespace",
        "drop",
        "incomplete_exec",
        "negative_window",
    ],
)
def test_wrong_evidence_and_ambiguous_clock_do_not_make_a_sequence(change) -> None:
    first, last = pair()
    window = timedelta(seconds=300)
    if change == "device":
        last.device_id = last.source_event.device_id = uuid4()
    elif change == "source":
        first.source_event.source = "process_collector"
    elif change == "rule":
        first.rule_id = "EXEC_TEMP_PATH_UID0"
    elif change == "event_ref":
        last.source_event_id = uuid4()
    elif change == "wall_clock":
        last.source_event.timestamp = first.timestamp - timedelta(seconds=1)
        last.timestamp = last.source_event.timestamp
    elif change == "namespace":
        last.source_event.data["after"]["user_namespace_level"] = 1
    elif change == "drop":
        data = last.source_event.data
        data["before"], data["after"] = data["after"], data["before"]
    elif change == "incomplete_exec":
        del first.source_event.data["boot_id"]
    else:
        window = timedelta(seconds=-1)
    assert evaluate((first, last), window) == ()


def test_real_uid_is_not_misrepresented_as_effective_uid_or_exploitation() -> None:
    first, last = pair()
    first.rule_id = "EXEC_FD_PATH"
    first.source_event.data["executable"] = "/proc/self/fd/3"
    first.source_event.data["uid"] = 0  # a real UID is not the task's before EUID
    (result,) = evaluate((first, last))
    assert result.confidence == "low" and result.aggregate_score == 20
    assert "authorization unknown" in result.reason


def test_only_one_member_is_not_a_sequence() -> None:
    first, last = pair()
    assert evaluate((first,)) == ()
    assert evaluate((last,)) == ()
