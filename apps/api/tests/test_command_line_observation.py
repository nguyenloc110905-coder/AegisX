from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegisx_api.schemas.event import EventBatchRequest


def command_event() -> dict:
    return {
        "id": str(uuid4()),
        "schema_version": 1,
        "timestamp": "2026-11-14T00:00:00Z",
        "event_type": "process.command_line_observed",
        "source": "process_snapshot",
        "data": {
            "pid": 42,
            "ppid": 1,
            "name": "bash",
            "executable": "/usr/bin/bash",
            "user": "student",
            "command_line": ["bash", "-c", "sleep 1"],
            "started_at": "2026-11-14T00:00:00Z",
            "command_line_complete": True,
        },
    }


def test_snapshot_command_observation_round_trips_without_kernel_identity() -> None:
    parsed = EventBatchRequest.model_validate({"events": [command_event()]}).events[0]
    assert parsed.event_type == "process.command_line_observed"
    assert parsed.source == "process_snapshot"
    assert parsed.data.model_dump()["command_line_complete"] is True
    assert parsed.data.model_dump()["process_start_time_ns"] is None


@pytest.mark.parametrize("complete", [None, "true", 1])
def test_command_completeness_is_required_and_uncoerced(complete: object) -> None:
    event = command_event()
    if complete is None:
        del event["data"]["command_line_complete"]
    else:
        event["data"]["command_line_complete"] = complete
    with pytest.raises(ValidationError):
        EventBatchRequest.model_validate({"events": [event]})


def test_snapshot_command_observation_rejects_other_sources_and_kernel_claims() -> None:
    event = command_event()
    event["source"] = "process_ebpf"
    with pytest.raises(ValidationError):
        EventBatchRequest.model_validate({"events": [event]})
    event["source"] = "process_snapshot"
    event["data"].update(boot_id=str(uuid4()), process_start_time_ns=1, kernel_event_time_ns=2)
    with pytest.raises(ValidationError):
        EventBatchRequest.model_validate({"events": [event]})


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("pid", True),
        ("pid", "42"),
        ("ppid", "1"),
        ("started_at", 1_700_000_000),
        ("command_line", ["x"] * 65),
        ("command_line", ["x" * 4097]),
        ("command_line", ["x" * 2049, "y" * 2048]),
        ("name", b"bash"),
        ("executable", b"/usr/bin/bash"),
        ("user", b"student"),
        ("command_line", [b"bash"]),
    ],
)
def test_snapshot_evidence_rejects_coerced_identity_and_oversized_argv(field, invalid) -> None:
    event = command_event()
    event["data"][field] = invalid
    with pytest.raises(ValidationError):
        EventBatchRequest.model_validate({"events": [event]})


def test_incomplete_bounded_command_line_is_valid_snapshot_evidence() -> None:
    event = command_event()
    event["data"]["command_line_complete"] = False
    parsed = EventBatchRequest.model_validate({"events": [event]}).events[0]
    assert parsed.data.model_dump()["command_line_complete"] is False
