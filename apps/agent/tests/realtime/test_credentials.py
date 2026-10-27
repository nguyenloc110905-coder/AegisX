import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from aegisx_agent.realtime.credentials import (
    CredentialChangeRecord,
    normalize_credential_record,
)
from aegisx_agent.realtime.normalization import ClockAnchor

GOLDEN = Path(__file__).parents[4] / "components/ebpf-helper/protocol/golden-v2.json"


def credential_payload() -> dict:
    vectors = json.loads(GOLDEN.read_text())["vectors"]
    data = next(v["payload"] for v in vectors if v["name"] == "credential_nonleader")
    return {key: value for key, value in data.items() if key not in {"session_id", "sequence"}}


def record(payload: dict | None = None) -> CredentialChangeRecord:
    return CredentialChangeRecord.model_validate_json(
        json.dumps(payload if payload is not None else credential_payload())
    )


def test_credential_event_uuid_is_replay_stable_and_task_scoped() -> None:
    item = record()
    anchor = ClockAnchor(0, datetime(2026, 1, 1, tzinfo=UTC))
    event = normalize_credential_record("dev-a", item, anchor)
    assert event.id == "235bb071-6b26-5375-8c2f-f017b9e68a03"
    assert event.id == normalize_credential_record("dev-a", item, anchor).id
    assert (
        event.id
        == normalize_credential_record(
            "dev-a", item, ClockAnchor(0, datetime(2027, 1, 1, tzinfo=UTC))
        ).id
    )
    assert event.event_type == "process.credentials_changed"
    assert event.source == "process_ebpf_credentials"
    assert event.severity_hint == "normal"
    assert event.data["pid"] == 42 and event.data["tid"] == 43
    assert event.data["subject_scope"] == "task"
    assert event.data["before"]["euid"] == 1000
    assert event.data["after"]["euid"] == 0
    for field in ["tid", "task_start_time_ns", "kernel_entry_time_ns", "kernel_event_time_ns"]:
        changed = credential_payload()
        changed[field] += 1
        assert normalize_credential_record("dev-a", record(changed), anchor).id != event.id
    assert normalize_credential_record("dev-b", item, anchor).id != event.id


@pytest.mark.parametrize(
    "change",
    [
        {"tid": True},
        {"tid": 0},
        {"tid": 2**31},
        {"tgid": 2**31},
        {"task_start_time_ns": 301},
        {"kernel_entry_time_ns": 401},
        {"kernel_event_time_ns": 2**63},
        {"observed_fields_version": True},
        {"subject_scope": "process"},
        {"capture_method": "setuid_attempt"},
        {"extra": 1},
    ],
)
def test_invalid_task_credential_evidence_is_rejected(change: dict) -> None:
    payload = credential_payload()
    payload.update(change)
    with pytest.raises(ValidationError):
        record(payload)


@pytest.mark.parametrize(
    "field,value",
    [
        ("euid", True),
        ("ruid", -1),
        ("sgid", 2**32),
        ("user_namespace_inum", 0),
        ("user_namespace_level", -1),
        ("user_namespace_level", 2**31),
    ],
)
def test_snapshot_does_not_coerce_unknown_or_invalid_scalars(field: str, value: object) -> None:
    payload = credential_payload()
    payload["before"][field] = value
    with pytest.raises(ValidationError):
        record(payload)


def test_missing_namespace_noop_and_snapshot_extra_fields_are_rejected() -> None:
    payload = credential_payload()
    del payload["before"]["user_namespace_inum"]
    with pytest.raises(ValidationError):
        record(payload)
    payload = credential_payload()
    payload["after"] = payload["before"]
    with pytest.raises(ValidationError):
        record(payload)
    payload = credential_payload()
    payload["before"]["capabilities"] = 0
    with pytest.raises(ValidationError):
        record(payload)


def test_credential_record_and_nested_snapshots_are_frozen() -> None:
    item = record()
    with pytest.raises(ValidationError):
        item.tid = 99
    with pytest.raises(ValidationError):
        item.before.euid = 0
