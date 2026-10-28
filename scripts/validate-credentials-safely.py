"""Run the bounded native credential acceptance test only in an authorized VM.

Requires the agent development environment (pytest), a prepared fixed root-owned
VM fixture waiting for its trigger, and the isolated test API. It never launches
root Python, malware, exploits or a fixture on the daily host. Reports establish
observations in this lab, not endpoint attestation or general malware efficacy.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPER = Path("/usr/libexec/aegisx/aegisx-ebpf-helper")


def assert_vm_authorization(
    machine_id,
    *,
    machine_path=Path("/etc/machine-id"),
    authorization=Path("/etc/aegisx-disposable-lab"),
):
    if os.getuid() == 0:
        raise RuntimeError("validator requires ordinary-user Python")
    if (
        len(machine_id) != 32
        or any(char not in "0123456789abcdef" for char in machine_id)
        or machine_path.read_text().strip() != machine_id
    ):
        raise RuntimeError("VM machine identity mismatch")
    if (
        subprocess.run(
            ["/usr/bin/systemd-detect-virt", "--vm"],
            capture_output=True,
            check=False,
            timeout=5,
        ).returncode
        != 0
    ):
        raise RuntimeError("validator requires a virtual machine, not the daily host")
    info = authorization.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
        or info.st_size > 4096
    ):
        raise RuntimeError("VM authorization must be a bounded root-owned regular file")
    fields = dict(
        line.split("=", 1)
        for line in authorization.read_text().splitlines()
        if "=" in line
    )
    if (
        fields.get("disposable") != "true"
        or fields.get("approved_by") != "user"
        or fields.get("machine_id") != machine_id
        or fields.get("purpose") != "credential-native-proof"
    ):
        raise RuntimeError(
            "recorded user authorization does not identify this disposable VM"
        )


def _private_json(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_size > 1024 * 1024
        ):
            raise RuntimeError("unsafe private validation artifact")
        return json.loads(stream.read(1024 * 1024 + 1))


def validate_consent(state):
    expected = {"version", "feature", "consented_at", "helper_path", "helper_sha256"}
    receipt = _private_json(state / "credentials-consent.json")
    if (
        not isinstance(receipt, dict)
        or set(receipt) != expected
        or type(receipt["version"]) is not int
        or receipt["version"] != 1
        or receipt["feature"] != "credential_changes"
        or receipt["helper_path"] != str(HELPER)
    ):
        raise RuntimeError("no exact credential consent")
    when = datetime.fromisoformat(receipt["consented_at"])
    if when.tzinfo is None or when.utcoffset() is None:
        raise RuntimeError("consent timestamp is not timezone-aware")
    spec = importlib.util.spec_from_file_location(
        "credential_support_proof", ROOT / "scripts/test-credential-support.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.validate_helper(HELPER)
    digest = hashlib.sha256(HELPER.read_bytes()).hexdigest()
    if receipt["helper_sha256"] != digest:
        raise RuntimeError("credential consent does not match installed helper")
    lifecycle = _private_json(state / "realtime-consent.json")
    if (
        not isinstance(lifecycle, dict)
        or lifecycle.get("helper_path") != str(HELPER)
        or lifecycle.get("helper_sha256") != digest
        or type(lifecycle.get("version")) is not int
        or lifecycle.get("version") != 1
    ):
        raise RuntimeError("lifecycle consent does not match installed helper")
    return digest


def validate_native_report(report, *, fixture_pid):
    required = {
        "native_credential_capture": True,
        "protocol_version": 2,
        "credential_coverage": "active",
        "lost": 0,
        "capture_errors": 0,
        "fixture_pid": fixture_pid,
        "nonleader_observed": True,
        "journal_reopen_exact": True,
        "local_replay_idempotent": True,
        "offline_refusal_preserved": True,
        "backend_replay_idempotent": True,
        "pending_after_delivery": 0,
    }
    if not isinstance(report, dict) or any(
        key not in report
        or type(report[key]) is not type(value)
        or report[key] != value
        for key, value in required.items()
    ):
        raise RuntimeError(
            "native capture/coverage/restart/offline proof is missing or failed"
        )
    if report.get("main_transitions") != [[0, 1000], [1000, 0]]:
        raise RuntimeError("native controlled main-task transitions are missing")
    events = report.get("credential_events")
    if (
        not isinstance(events, list)
        or len(events) < 4
        or any(
            event.get("event_type") != "process.credentials_changed"
            or event.get("source") != "process_ebpf_credentials"
            for event in events
        )
    ):
        raise RuntimeError("native task credential evidence is missing")
    if not any(
        event["data"]["pid"] == fixture_pid and event["data"]["tid"] != fixture_pid
        for event in events
    ):
        raise RuntimeError("native nonleader evidence is missing")
    for key in ("local_capture_latency_ms", "ingestion_http_round_trip_ms"):
        if (
            not isinstance(report.get(key), list)
            or not report[key]
            or any(
                type(value) not in (int, float) or value < 0 for value in report[key]
            )
        ):
            raise RuntimeError("native latency measurements are missing")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm-machine-id", required=True)
    parser.add_argument("--fixture-pid", required=True, type=int)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--api-url",
        choices=("http://10.0.2.2:58038", "http://127.0.0.1:58038"),
        required=True,
    )
    args = parser.parse_args(argv)
    try:
        assert_vm_authorization(args.vm_machine_id)
        if not 0 < args.fixture_pid <= 2**31 - 1:
            raise RuntimeError("invalid controlled fixture PID")
        digest = validate_consent(args.state_dir)
        parent = args.output.parent.lstat()
        if (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid != os.getuid()
            or parent.st_mode & 0o077
            or args.output.exists()
            or args.output.is_symlink()
        ):
            raise RuntimeError(
                "report requires a private owned directory and a new filename"
            )
        environment = {
            **os.environ,
            "AEGISX_NATIVE_CREDENTIAL_VM_ID": args.vm_machine_id,
            "AEGISX_NATIVE_CREDENTIAL_FIXTURE_PID": str(args.fixture_pid),
            "AEGISX_NATIVE_CREDENTIAL_TEST_API_URL": args.api_url,
            "AEGISX_NATIVE_CREDENTIAL_REPORT": str(args.output),
        }
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                str(ROOT / "apps/agent/tests/realtime/test_credentials_native.py"),
                "-q",
            ],
            cwd=ROOT,
            env=environment,
            check=False,
            timeout=40,
        )
        if result.returncode != 0:
            raise RuntimeError("native credential pipeline test failed")
        report = _private_json(args.output)
        validate_native_report(report, fixture_pid=args.fixture_pid)
        # Read-only audit: the child created the private report; do not rewrite it.
        print(
            json.dumps(
                {
                    "native_pipeline": "passed",
                    "helper_sha256": digest,
                    "report": str(args.output),
                    "backend_detection_audit": "pending separate read-only PostgreSQL verification",
                }
            )
        )
        return 0
    except (
        RuntimeError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as error:
        print(
            f"[failed] credential VM validation: {type(error).__name__}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
