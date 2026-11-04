"""Zero links describe the final executed file, not intent or content trust."""

from copy import deepcopy

import pytest
from test_exec_provenance_v2 import v2_metadata

from aegisx_api.detection.defaults import create_default_engine
from detection.test_execution import execution


def source_event():
    source = execution()
    source.data["exec_file_provenance"] = {**v2_metadata(), "link_count": 0}
    return source


def matches(source):
    return [
        result
        for result in create_default_engine().evaluate(source)
        if result.rule_id == "EXEC_ZERO_LINK_FILE"
    ]


def test_zero_link_final_file_has_low_score_and_exact_event_reference() -> None:
    source = source_event()
    original = deepcopy(source.data)
    (result,) = matches(source)
    assert (result.severity, result.score_contribution) == ("low", 10)
    assert result.source_event_id == source.id
    assert result.evidence_event_ids == (source.id,)
    assert (result.device_id, result.timestamp) == (source.device_id, source.timestamp)
    assert "PID 42" in result.reason
    assert "zero" in result.reason
    assert "final" in result.reason
    assert "not proof of malware" in result.reason
    assert len(result.reason) <= 2048
    assert source.data == original


@pytest.mark.parametrize("path", ["/usr/bin/true", "./owned-copy", "/proc/self/fd/3"])
def test_match_uses_file_evidence_instead_of_a_path_pattern(path: str) -> None:
    source = source_event()
    source.data["executable"] = path
    assert len(matches(source)) == 1


@pytest.mark.parametrize("links", [1, 2, 2**32 - 1])
def test_linked_legitimate_executable_is_not_zero_link_activity(links: int) -> None:
    source = source_event()
    source.data["exec_file_provenance"]["link_count"] = links
    assert matches(source) == []


def test_legitimate_anonymous_execution_is_not_a_high_risk_malware_verdict() -> None:
    (result,) = matches(source_event())
    assert result.severity == "low"
    assert "legitimate" in result.reason
    assert "anonymous" in result.reason


@pytest.mark.parametrize("state", ["unknown", "unavailable"])
def test_missing_capture_is_not_manufactured_into_zero_links(state: str) -> None:
    source = source_event()
    source.data["exec_file_provenance"] = v2_metadata(state)
    assert matches(source) == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("link_count", False),
        ("link_count", "0"),
        ("link_count", 0.0),
        ("link_count", -1),
        ("link_count", None),
        ("file_type", 0x4000),
        ("file_type", True),
        ("inode", True),
        ("identity_scope", "userspace_stat"),
        ("version", True),
        ("version", "2"),
        ("filesystem_magic", None),
        ("scope", "original_script"),
        ("capture_method", "stat_after_exec"),
        ("reason", "read_failure"),
    ],
)
def test_malformed_or_nonregular_metadata_cannot_match(field: str, value: object) -> None:
    source = source_event()
    source.data["exec_file_provenance"][field] = value
    assert matches(source) == []


@pytest.mark.parametrize("value", [None, {}, "metadata", [], 0])
def test_absent_or_invalid_container_does_not_match(value: object) -> None:
    source = source_event()
    source.data["exec_file_provenance"] = value
    assert matches(source) == []


def test_historical_v1_metadata_is_not_rescored() -> None:
    source = source_event()
    metadata = source.data["exec_file_provenance"]
    metadata["version"] = 1
    del metadata["identity_scope"], metadata["filesystem_magic"]
    assert matches(source) == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("pid", True),
        ("pid", 2**31),
        ("uid", "1000"),
        ("boot_id", None),
        ("kernel_event_time_ns", 999),
        ("process_start_time_ns", False),
        ("name", ""),
        ("executed_at", "not-a-time"),
    ],
)
def test_incomplete_or_malformed_exec_evidence_cannot_match(field: str, value: object) -> None:
    source = source_event()
    source.data[field] = value
    assert matches(source) == []


@pytest.mark.parametrize("event_type", ["process.started", "process.exited", "system.status"])
def test_only_successful_exec_observations_are_eligible(event_type: str) -> None:
    source = source_event()
    source.event_type = event_type
    assert matches(source) == []


def test_polling_cannot_claim_kernel_file_evidence() -> None:
    source = source_event()
    source.source = "process_collector"
    assert matches(source) == []
