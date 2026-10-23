import hashlib
import json
import sys
import venv
from pathlib import Path

import pytest
from test_persistence_acceptance import decode, native_report

from aegisx_launcher import persistence_snapshot as snapshot
from aegisx_launcher import persistence_verification as verification

ROOT = Path(__file__).resolve().parents[3]


def payload() -> bytes:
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
                boot_id="11111111-1111-4111-8111-111111111111",
                started_at="2026-10-23T00:00:00Z",
                ended_at="2026-10-23T00:00:01Z",
                started_monotonic_ns=1020000000,
                ended_monotonic_ns=1150000000,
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


def acquired(raw: bytes | None = None) -> verification.AcquiredSession:
    proof = decode(native_report())
    assert isinstance(proof, verification.AcquisitionProof)
    return verification.AcquiredSession(proof, payload() if raw is None else raw, 1200000000)


def test_existing_agent_domain_decoder_validates_real_private_pipe_exchange() -> None:
    if not (ROOT / "apps/agent/.venv/bin/python").is_file():
        pytest.skip("prepare agent environment with uv sync --project apps/agent")
    session = acquired()
    result = snapshot.validate_acquired_snapshot(ROOT, session)
    assert result.acquired is session
    assert result.snapshot.sha256 == hashlib.sha256(session.snapshot_payload).hexdigest()
    assert result.snapshot.complete_scopes == (
        "cron_system_directory",
        "cron_system_file",
        "systemd_system",
    )
    assert result.snapshot.entry_count == 0
    assert not hasattr(result, "report_sha256")


def test_real_agent_decoder_rejects_malformed_domain_without_raw_data_in_error() -> None:
    if not (ROOT / "apps/agent/.venv/bin/python").is_file():
        pytest.skip("prepare agent environment with uv sync --project apps/agent")
    data = json.loads(payload())
    data["scopes"][0]["entries"] = {"PRIVATE_MARKER.service": {"sha256": "PRIVATE_MARKER"}}
    with pytest.raises(verification.VerificationRejected) as error:
        snapshot.validate_acquired_snapshot(ROOT, acquired(json.dumps(data).encode()))
    assert "PRIVATE_MARKER" not in str(error.value)


@pytest.mark.parametrize("mode", ["flood", "timeout"])
def test_owned_decoder_failure_is_bounded_and_reaped(
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    program = "import sys,time;sys.stdin.buffer.read();" + (
        "sys.stdout.write('x'*10000);sys.stdout.flush()" if mode == "flood" else "time.sleep(10)"
    )
    monkeypatch.setattr(snapshot, "decoder_command", lambda _root: (sys.executable, "-c", program))
    monkeypatch.setattr(snapshot, "_TIMEOUT_NS", 100000000)
    processes = []
    original = snapshot.subprocess.Popen

    def spawn(*args: object, **kwargs: object) -> object:
        process = original(*args, **kwargs)
        processes.append(process)
        return process

    monkeypatch.setattr(snapshot.subprocess, "Popen", spawn)
    with pytest.raises(verification.VerificationRejected):
        snapshot.validate_acquired_snapshot(ROOT, acquired())
    assert len(processes) == 1 and processes[0].poll() is not None


def test_missing_decoder_is_refused_before_native_privileged_session(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden(*args: object, **kwargs: object) -> object:
        raise AssertionError("privileged session must not be opened")

    monkeypatch.setattr(verification.InstalledVerifier, "acquire", forbidden)
    with pytest.raises(verification.VerificationRejected):
        verification.InstalledVerifier().acquire_snapshot(tmp_path, confirmed=True)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("mode", ["module", "dependency"])
def test_stale_decoder_environment_cannot_start_privileged_acquisition(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    environment = tmp_path / "apps/agent/.venv"
    venv.EnvBuilder(with_pip=False).create(environment)
    if mode == "dependency":
        site = (
            environment
            / f"lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages"
        )
        (site / "agent-source.pth").write_text(str(ROOT / "apps/agent/src") + "\n")

    def forbidden(*args: object, **kwargs: object) -> object:
        raise AssertionError("stale decoder must refuse BEFORE privileged acquisition")

    monkeypatch.setattr(verification.InstalledVerifier, "acquire", forbidden)
    with pytest.raises(verification.VerificationRejected):
        verification.InstalledVerifier().acquire_snapshot(tmp_path, confirmed=True)


def test_public_acquisition_runs_domain_validation_after_completed_native_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not (ROOT / "apps/agent/.venv/bin/python").is_file():
        pytest.skip("prepare agent environment with uv sync --project apps/agent")
    session = acquired()

    def acquire(self: object, *, confirmed: bool = False) -> verification.AcquiredSession:
        assert confirmed is True
        return session  # Only privileged acquisition is substituted; domain decoder is real.

    monkeypatch.setattr(verification.InstalledVerifier, "acquire", acquire)
    result = verification.InstalledVerifier().acquire_snapshot(ROOT, confirmed=True)
    assert result.snapshot.scan_id == "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    assert result.acquired is session
