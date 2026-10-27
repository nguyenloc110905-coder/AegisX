import json
import os

from aegisx_agent.realtime.coordinator import CoordinatorStatus, RealtimeState
from aegisx_agent.runtime_status import publish_runtime_status


def test_runtime_status_is_private_atomic_and_contains_no_raw_evidence(tmp_path) -> None:
    path = tmp_path / "runtime.json"
    publish_runtime_status(path, CoordinatorStatus(RealtimeState.REALTIME_HEALTHY, lost=2))
    payload = json.loads(path.read_text())
    assert payload["pid"] == os.getpid()
    assert payload["state"] == "REALTIME_HEALTHY"
    assert payload["lost"] == 2
    assert path.stat().st_mode & 0o777 == 0o600
    publish_runtime_status(path, None, stopped=True)
    assert json.loads(path.read_text())["state"] == "STOPPED"
    assert len(list(tmp_path.iterdir())) == 1


def test_runtime_write_failure_does_not_interrupt_agent(tmp_path) -> None:
    path = tmp_path / "nonexistent" / "runtime.json"
    publish_runtime_status(path, CoordinatorStatus(RealtimeState.REALTIME_HEALTHY))
    assert not path.exists()


def test_runtime_v2_separates_credential_failure_from_lifecycle_health(tmp_path) -> None:
    from aegisx_agent.realtime.credentials import CredentialCoverageStatus

    path = tmp_path / "runtime.json"
    credential_status = CredentialCoverageStatus(
        state="failed",
        reason="capture_failure",
        produced=0,
        consumed=0,
        lost=0,
        capture_errors=1,
        last_credential_sequence=0,
        ring_size=1024 * 1024,
    )
    publish_runtime_status(
        path, CoordinatorStatus(RealtimeState.REALTIME_HEALTHY, credentials=credential_status)
    )
    payload = json.loads(path.read_text())
    assert payload["schema_version"] == 2
    assert payload["state"] == "REALTIME_HEALTHY" and payload["lost"] == 0
    assert payload["credentials"]["state"] == "failed"
    assert payload["credentials"]["capture_errors"] == 1
