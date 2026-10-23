import copy
import hashlib
import json

import pytest

from aegisx_agent.persistence import acceptance


def snapshot() -> bytes:
    scopes = []
    for name, family in (
        ("systemd_system", "systemd"),
        ("cron_system_file", "cron"),
        ("cron_system_directory", "cron"),
    ):
        scopes.append(
            dict(
                scope_id=name,
                family=family,
                root_id=name,
                scan_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                boot_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                started_at="2026-10-23T00:00:00Z",
                ended_at="2026-10-23T00:00:01Z",
                started_monotonic_ns=1100000000,
                ended_monotonic_ns=2200000000,
                collector_policy_version=1,
                complete=True,
                failure_category=None,
                entries={},
            )
        )
    return json.dumps(
        dict(
            protocol_version=1,
            helper_version="0.1.0",
            session_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            scopes=scopes,
        )
    ).encode()


def expectation() -> bytes:
    return json.dumps(
        dict(
            version=1,
            boot_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            started_ns=1000000000,
            observed_ns=2000000000,
            received_ns=2300000000,
            unavailable_sources=[],
        )
    ).encode()


def test_snapshot_is_bound_to_native_boot_and_observation_interval() -> None:
    raw = snapshot()
    result = acceptance.validate_snapshot(raw, expectation())
    assert result["outcome"] == "SNAPSHOT_VALIDATED"
    assert result["snapshot_sha256"] == hashlib.sha256(raw).hexdigest()
    assert result["complete_scopes"] == [
        "cron_system_directory",
        "cron_system_file",
        "systemd_system",
    ]
    assert result["entry_count"] == 0
    assert "report_sha256" not in result  # Not complete installer acceptance.


@pytest.mark.parametrize(
    "mutation",
    [
        "boot",
        "before_native",
        "before_observation",
        "future",
        "malformed",
        "duplicate",
        "unsafe_empty",
    ],
)
def test_invalid_or_unbound_snapshot_is_refused(mutation: str) -> None:
    data = json.loads(snapshot())
    expected = json.loads(expectation())
    if mutation == "boot":
        expected["boot_id"] = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    elif mutation == "before_native":
        data["scopes"][0]["started_monotonic_ns"] = 900000000
    elif mutation == "before_observation":
        data["scopes"][0]["ended_monotonic_ns"] = 1900000000
    elif mutation == "future":
        data["scopes"][0]["ended_monotonic_ns"] = 2400000000
    elif mutation == "malformed":
        data["scopes"][0]["complete"] = 1
    elif mutation == "duplicate":
        data["scopes"][1] = copy.deepcopy(data["scopes"][0])
    else:
        expected["unavailable_sources"] = ["etc/crontab"]
    with pytest.raises(ValueError):
        acceptance.validate_snapshot(json.dumps(data).encode(), json.dumps(expected).encode())


def test_unavailable_source_is_retained_as_incomplete_not_empty_complete() -> None:
    data = json.loads(snapshot())
    data["scopes"][1].update(complete=False, failure_category="MISSING_ROOT")
    expected = json.loads(expectation())
    expected["unavailable_sources"] = ["etc/crontab"]
    result = acceptance.validate_snapshot(json.dumps(data).encode(), json.dumps(expected).encode())
    assert result["incomplete_scopes"] == {"cron_system_file": "MISSING_ROOT"}
    assert "cron_system_file" not in result["complete_scopes"]
