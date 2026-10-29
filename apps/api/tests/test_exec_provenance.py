"""Provenance must survive validation, never silently disappear or gain false precision."""

from copy import deepcopy
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegisx_api.schemas.event import EventBatchRequest


def available_provenance() -> dict:
    return {
        "version": 1,
        "state": "available",
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
        "reason": "none",
        "dev_major": 4095,
        "dev_minor": 1048575,
        "inode": 18446744073709551615,
        "file_type": 32768,
        "link_count": 4294967295,
    }


def exec_event() -> dict:
    timestamp = datetime.now(UTC).isoformat()
    return {
        "id": str(uuid4()),
        "schema_version": 1,
        "timestamp": timestamp,
        "event_type": "process.exec_observed",
        "source": "process_ebpf",
        "data": {
            "pid": 4242,
            "ppid": 1,
            "name": "true",
            "executable": "/usr/bin/true",
            "executed_at": timestamp,
            "uid": 1000,
            "boot_id": str(uuid4()),
            "process_start_time_ns": 1000,
            "kernel_event_time_ns": 2000,
        },
    }


def validate(event: dict) -> dict:
    batch = EventBatchRequest.model_validate({"events": [event]})
    return batch.events[0].data.model_dump(mode="json", exclude_none=True)


def test_available_round_trip_preserves_u64_inode() -> None:
    event = exec_event()
    event["data"]["exec_file_provenance"] = available_provenance()
    assert validate(event)["exec_file_provenance"] == {
        "version": 1,
        "state": "available",
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
        "reason": "none",
        "dev_major": 4095,
        "dev_minor": 1048575,
        "inode": 18446744073709551615,
        "file_type": 32768,
        "link_count": 4294967295,
    }


@pytest.mark.parametrize(
    ("state", "reason"),
    [
        ("unknown", "read_failure"),
        ("unknown", "missing_file"),
        ("unavailable", "feature_unavailable"),
    ],
)
def test_unavailable_states_have_no_file_scalars(state: str, reason: str) -> None:
    event = exec_event()
    metadata = {
        key: value
        for key, value in available_provenance().items()
        if key in {"version", "capture_method", "scope"}
    }
    metadata.update(state=state, reason=reason)
    event["data"]["exec_file_provenance"] = metadata
    assert validate(event)["exec_file_provenance"] == metadata


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("version", True),
        ("version", "1"),
        ("version", 1.0),
        ("version", 2),
        ("state", "trusted"),
        ("capture_method", "proc_exe_lookup"),
        ("scope", "original_script"),
        ("reason", "read_failure"),
        ("dev_major", True),
        ("dev_major", -1),
        ("dev_major", 4096),
        ("dev_minor", -1),
        ("dev_minor", 1048576),
        ("inode", True),
        ("inode", -1),
        ("inode", 18446744073709551616),
        ("inode", "123"),
        ("inode", 1.0),
        ("inode", None),
        ("file_type", True),
        ("file_type", 0),
        ("file_type", 33261),
        ("link_count", -1),
        ("link_count", True),
        ("link_count", 4294967296),
        ("link_count", "0"),
        ("kernel_address", 123),
    ],
)
def test_reject_invalid_provenance_contract(field: str, value: object) -> None:
    event = exec_event()
    event["data"]["exec_file_provenance"] = {**available_provenance(), field: value}
    with pytest.raises(ValidationError):
        validate(event)


@pytest.mark.parametrize("missing", list(available_provenance()))
def test_available_requires_every_provenance_field(missing: str) -> None:
    event = exec_event()
    metadata = available_provenance()
    del metadata[missing]
    event["data"]["exec_file_provenance"] = metadata
    with pytest.raises(ValidationError):
        validate(event)


@pytest.mark.parametrize("state", ["unknown", "unavailable"])
@pytest.mark.parametrize("scalar", ["dev_major", "dev_minor", "inode", "file_type", "link_count"])
@pytest.mark.parametrize("value", [0, None])
def test_unknown_metadata_forbids_even_null_or_zero_scalars(
    state: str,
    scalar: str,
    value: object,
) -> None:
    event = exec_event()
    metadata = {
        key: val
        for key, val in available_provenance().items()
        if key in {"version", "capture_method", "scope"}
    }
    metadata.update(
        state=state, reason="read_failure" if state == "unknown" else "feature_unavailable"
    )
    metadata[scalar] = value
    event["data"]["exec_file_provenance"] = metadata
    with pytest.raises(ValidationError):
        validate(event)


@pytest.mark.parametrize(
    "state,reason",
    [
        ("unknown", "none"),
        ("unknown", "feature_unavailable"),
        ("unavailable", "none"),
        ("unavailable", "read_failure"),
    ],
)
def test_unknown_metadata_requires_matching_reason(state: str, reason: str) -> None:
    event = exec_event()
    event["data"]["exec_file_provenance"] = {
        "version": 1,
        "state": state,
        "reason": reason,
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
    }
    with pytest.raises(ValidationError):
        validate(event)


@pytest.mark.parametrize(
    "field,value",
    [
        ("source", "process_collector"),
        ("source", "test"),
        ("boot_id", None),
        ("process_start_time_ns", None),
        ("kernel_event_time_ns", None),
    ],
)
def test_provenance_requires_exec_source_and_identity(field: str, value: object) -> None:
    event = exec_event()
    event["data"]["exec_file_provenance"] = available_provenance()
    target = event if field == "source" else event["data"]
    target[field] = value
    with pytest.raises(ValidationError):
        validate(event)


@pytest.mark.parametrize("metadata", [available_provenance(), None])
def test_non_exec_event_rejects_provenance(metadata: object) -> None:
    event = exec_event()
    event["event_type"] = "process.resource_usage"
    event["source"] = "process_collector"
    event["data"] = {
        "pid": 4242,
        "cpu_percent": 0,
        "memory_bytes": 1024,
        "exec_file_provenance": deepcopy(metadata),
    }
    with pytest.raises(ValidationError):
        validate(event)


@pytest.mark.parametrize("with_null", [False, True])
def test_legacy_exec_remains_valid(with_null: bool) -> None:
    event = exec_event()
    event["data"]["unrelated_legacy_extension"] = "ignored as before"
    if with_null:
        event["data"]["exec_file_provenance"] = None
    assert "exec_file_provenance" not in validate(event)


def test_zero_inode_and_zero_link_count_are_observations_not_missing_metadata() -> None:
    event = exec_event()
    event["data"]["exec_file_provenance"] = {
        **available_provenance(),
        "inode": 0,
        "link_count": 0,
        "dev_major": 0,
        "dev_minor": 0,
    }
    assert validate(event)["exec_file_provenance"]["state"] == "available"
    assert validate(event)["exec_file_provenance"]["inode"] == 0


def test_default_serialization_preserves_unknown_without_fabricated_scalar_fields() -> None:
    event = exec_event()
    event["data"]["exec_file_provenance"] = {
        "version": 1,
        "state": "unknown",
        "reason": "read_failure",
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
    }
    serialized = EventBatchRequest.model_validate({"events": [event]}).model_dump(mode="json")
    assert serialized["events"][0]["data"]["exec_file_provenance"] == {
        "version": 1,
        "state": "unknown",
        "reason": "read_failure",
        "capture_method": "sched_process_exec_bprm_file",
        "scope": "final_bprm_file",
    }
    # Serialized evidence must itself still satisfy the strict ingestion contract.
    assert EventBatchRequest.model_validate(serialized)


@pytest.mark.parametrize("explicit_null", [False, True])
def test_default_serialization_omits_legacy_provenance(explicit_null: bool) -> None:
    event = exec_event()
    if explicit_null:
        event["data"]["exec_file_provenance"] = None
    serialized = EventBatchRequest.model_validate({"events": [event]}).model_dump(mode="json")
    assert "exec_file_provenance" not in serialized["events"][0]["data"]
