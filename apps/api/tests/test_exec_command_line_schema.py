"""The exec event schema carries the in-kernel argv captured at sched_process_exec.

Argv is read in-kernel from mm->arg_start..arg_end and shipped with the exec
event, so process.exec_observed must accept a bounded command_line (and default
it to empty for older evidence)."""

from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegisx_api.schemas.event import ProcessExecObservedData

_IDENTITY = {
    "boot_id": uuid4(),
    "process_start_time_ns": 1_000,
    "kernel_event_time_ns": 2_000,
}


def _data(**overrides: object) -> dict[str, object]:
    return {
        "pid": 4242,
        "ppid": 1,
        "name": "bash",
        "executable": "/usr/bin/bash",
        "executed_at": "2026-11-22T10:00:00+00:00",
        "uid": 1000,
        **_IDENTITY,
        **overrides,
    }


def test_exec_data_accepts_in_kernel_command_line() -> None:
    data = ProcessExecObservedData.model_validate(
        _data(command_line=["bash", "-c", ": payload"])
    )
    assert data.command_line == ["bash", "-c", ": payload"]


def test_exec_data_defaults_command_line_to_empty() -> None:
    data = ProcessExecObservedData.model_validate(_data())
    assert data.command_line == []


def test_exec_data_rejects_overlong_command_line() -> None:
    with pytest.raises(ValidationError):
        ProcessExecObservedData.model_validate(_data(command_line=["a" * 5000]))

    with pytest.raises(ValidationError):
        ProcessExecObservedData.model_validate(_data(command_line=["x"] * 65))
