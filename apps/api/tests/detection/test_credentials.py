import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import TypeAdapter, ValidationError

from aegisx_api.detection.defaults import create_default_engine
from aegisx_api.models.event import Event
from aegisx_api.schemas.event import TelemetryCoverageGapData, TelemetryEvent


def credential_event() -> Event:
    vectors = json.loads(
        (
            Path(__file__).resolve().parents[4] / "components/ebpf-helper/protocol/golden-v2.json"
        ).read_text()
    )["vectors"]
    data = copy.deepcopy(next(v["payload"] for v in vectors if v["name"] == "credential_nonleader"))
    data["pid"] = data.pop("tgid")
    for key in ("session_id", "sequence"):
        del data[key]
    return Event(
        id=uuid4(),
        device_id=uuid4(),
        schema_version=1,
        timestamp=datetime.now(UTC),
        event_type="process.credentials_changed",
        source="process_ebpf_credentials",
        severity_hint="normal",
        metadata_={},
        data=data,
    )


def test_effective_uid_zero_transition_matches_exact_source_event() -> None:
    event = credential_event()
    results = create_default_engine().evaluate(event)
    assert len(results) == 1
    result = results[0]
    assert (result.rule_id, result.severity, result.score_contribution) == (
        "EFFECTIVE_UID_ZERO_TRANSITION",
        "low",
        10,
    )
    assert result.evidence_event_ids == (event.id,)
    assert result.source_event_id == event.id
    assert f"TGID {event.data['pid']}" in result.reason
    assert f"TID {event.data['tid']}" in result.reason
    assert "authorization unknown" in result.reason


def test_legitimate_transition_remains_low() -> None:
    # Identical credential facts can be produced by an authorized privileged tool.
    result = create_default_engine().evaluate(credential_event())[0]
    assert result.severity == "low" and result.score_contribution == 10
    assert "legitimate" in result.reason
    assert "not proof of exploitation" in result.reason


@pytest.mark.parametrize(
    "change", ["namespace", "namespace_inode", "drop", "ruid_only", "wrong_source", "wrong_type"]
)
def test_nonmatches_do_not_invent_privilege_escalation(change: str) -> None:
    event = credential_event()
    if change == "namespace":
        event.data["after"]["user_namespace_level"] = 1
    elif change == "namespace_inode":
        event.data["after"]["user_namespace_inum"] += 1
    elif change == "drop":
        event.data["before"], event.data["after"] = event.data["after"], event.data["before"]
    elif change == "ruid_only":
        event.data["after"] = dict(event.data["before"], ruid=0)
    elif change == "wrong_source":
        event.source = "process_collector"
    else:
        event.event_type = "process.started"
    assert create_default_engine().evaluate(event) == []


@pytest.mark.parametrize(
    "key,value",
    [
        ("tid", True),
        ("tid", 0),
        ("kernel_entry_time_ns", -1),
        ("process_start_time_ns", 2**63),
        ("subject_scope", "process"),
        ("capture_method", "polling"),
        ("before", {}),
        ("after", None),
        ("boot_id", "invalid"),
        ("observed_fields_version", True),
    ],
)
def test_malformed_direct_model_fails_closed(key: str, value) -> None:
    event = credential_event()
    event.data[key] = value
    assert create_default_engine().evaluate(event) == []


def test_wire_contract_preserves_exact_credential_data_and_rejects_unknown_fields() -> None:
    event = credential_event()
    envelope = {
        "id": str(event.id),
        "schema_version": 1,
        "timestamp": event.timestamp.isoformat(),
        "event_type": event.event_type,
        "source": event.source,
        "data": event.data,
    }
    adapter = TypeAdapter(TelemetryEvent)
    parsed = adapter.validate_python(envelope)
    assert parsed.data.model_dump(mode="json") == event.data
    envelope["data"] = {**event.data, "untracked_secret": "must-not-be-admitted"}
    with pytest.raises(ValidationError):
        adapter.validate_python(envelope)


@pytest.mark.parametrize(
    "component,recovery,accepted",
    [
        ("realtime_credentials", "unavailable", True),
        ("realtime_credentials", "realtime", True),
        ("realtime_credentials", "polling", False),
        ("realtime_process", "realtime", False),
    ],
)
def test_credential_coverage_gap_never_claims_polling_recovery(
    component: str, recovery: str, accepted: bool
) -> None:
    payload = {
        "gap_id": str(uuid4()),
        "component": component,
        "category": "CREDENTIAL_CAPTURE_FAILURE",
        "started_at": datetime.now(UTC),
        "ended_at": datetime.now(UTC),
        "recovery_mode": recovery,
        "reason": "credential_capture_failure",
    }
    if accepted:
        assert TelemetryCoverageGapData.model_validate(payload).component == component
    else:
        with pytest.raises(ValidationError):
            TelemetryCoverageGapData.model_validate(payload)
