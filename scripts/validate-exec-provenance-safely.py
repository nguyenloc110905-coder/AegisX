"""Bounded ordinary-user provenance pipeline proof, authorized disposable VMs only.

This does not install/enable the product or certify whole-foundation acceptance.
PID-reuse, fault-injected capture and overload are separate release gates.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
CASES = {
    "elf",
    "fast_exit",
    "repeated_exec",
    "fd_path",
    "unlinked_fd_path",
    "fd_execveat",
    "unlinked_fd_execveat",
    "shebang",
    "explicit_interpreter",
    "symlink",
    "hardlink",
    "failed_exec",
}


def check_identity(
    *, expected, actual, uid, euid, virtual_machine, marker_uid, marker_mode, marker
):
    if uid == 0 or uid != euid:
        raise RuntimeError("validator requires ordinary-user Python")
    if (
        len(expected) != 32
        or any(c not in "0123456789abcdef" for c in expected)
        or actual != expected
        or virtual_machine is not True
    ):
        raise RuntimeError("authorized VM identity mismatch")
    if (
        marker_uid != 0
        or not stat.S_ISREG(marker_mode)
        or marker_mode & 0o022
        or len(marker) > 4096
    ):
        raise RuntimeError("unsafe VM authorization")
    fields = {}
    for line in marker.splitlines():
        if "=" not in line:
            raise RuntimeError("invalid VM authorization")
        key, value = line.split("=", 1)
        if key in fields:
            raise RuntimeError("ambiguous VM authorization")
        fields[key] = value
    required = {
        "purpose": "exec-provenance-native-proof",
        "approved_by": "user",
        "disposable": "true",
        "machine_id": expected,
    }
    if any(fields.get(k) != v for k, v in required.items()):
        raise RuntimeError("missing recorded VM authorization")


def check_budget(value):
    if type(value) is not int or not 1 <= value <= 128:
        raise RuntimeError("fixture budget must be a finite integer from 1 to 128")


def check_output(path):
    info = path.parent.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or path.exists()
        or path.is_symlink()
    ):
        raise RuntimeError("report needs a private owned directory and new filename")


def check_report(
    report,
    *,
    machine_id,
    run_id,
    digest,
    started_at_ns,
    ended_at_ns,
    credentials,
    required_cases,
):
    required = {
        "machine_id": machine_id,
        "run_id": run_id,
        "helper_sha256": digest,
        "native_capture": True,
        "protocol_version": 3,
        "provenance_state": "active",
        "credentials_requested": credentials,
        "lost": 0,
        "journal_reopen_exact": True,
        "local_replay_idempotent": True,
        "offline_refusal_preserved": True,
        "backend_replay_idempotent": True,
        "pending_after_delivery": 0,
    }
    if not isinstance(report, dict) or any(
        type(report.get(k)) is not type(v) or report[k] != v
        for k, v in required.items()
    ):
        raise RuntimeError("native pipeline proof is missing or failed")
    when = report.get("generated_at_ns")
    if type(when) is not int or not started_at_ns <= when <= ended_at_ns:
        raise RuntimeError("stale native proof")
    cases = report.get("case_results")
    if not isinstance(cases, dict) or any(
        cases.get(k) is not True for k in required_cases
    ):
        raise RuntimeError("native fixture evidence is incomplete")


def load_proof():
    spec = importlib.util.spec_from_file_location(
        "exec_provenance_support", ROOT / "scripts/test-provenance-support.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def authorize(machine_id):
    marker = Path("/etc/aegisx-exec-provenance-lab")
    descriptor = os.open(marker, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
            raise RuntimeError("unsafe VM authorization")
        body = stream.read(4097).decode()
    check_identity(
        expected=machine_id,
        actual=Path("/etc/machine-id").read_text().strip(),
        uid=os.getuid(),
        euid=os.geteuid(),
        marker_uid=info.st_uid,
        marker_mode=info.st_mode,
        marker=body,
        virtual_machine=subprocess.run(
            ["/usr/bin/systemd-detect-virt", "--vm"],
            capture_output=True,
            check=False,
            timeout=5,
        ).returncode
        == 0,
    )


def private_report(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_size > 1024 * 1024
        ):
            raise RuntimeError("unsafe native report")
        raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise RuntimeError("native report exceeds bound")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise RuntimeError("ambiguous native report")
            result[key] = value
        return result

    return json.loads(raw, object_pairs_hook=unique)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm-machine-id", required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fixture-budget", type=int, default=16)
    parser.add_argument("--credentials", action="store_true")
    parser.add_argument(
        "--api-url",
        required=True,
        choices=("http://10.0.2.2:58039", "http://127.0.0.1:58039"),
    )
    args = parser.parse_args(argv)
    try:
        authorize(args.vm_machine_id)
        check_budget(args.fixture_budget)
        check_output(args.output)
        proof = load_proof()
        proof.validate_helper(args.helper)
        digest = hashlib.sha256(args.helper.read_bytes()).hexdigest()
        run_id = uuid4().hex
        started = time.time_ns()
        environment = {
            **os.environ,
            "AEGISX_NATIVE_PROVENANCE_VM_ID": args.vm_machine_id,
            "AEGISX_NATIVE_PROVENANCE_HELPER": str(args.helper),
            "AEGISX_NATIVE_PROVENANCE_API_URL": args.api_url,
            "AEGISX_NATIVE_PROVENANCE_REPORT": str(args.output),
            "AEGISX_NATIVE_PROVENANCE_RUN_ID": run_id,
            "AEGISX_NATIVE_PROVENANCE_BUDGET": str(args.fixture_budget),
            "AEGISX_NATIVE_PROVENANCE_CREDENTIALS": "1" if args.credentials else "0",
        }
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                str(ROOT / "apps/agent/tests/realtime/test_provenance_native.py"),
                "--basetemp",
                str(args.output.parent / ("pytest-" + run_id)),
                "-q",
            ],
            cwd=ROOT,
            env=environment,
            timeout=120,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("native provenance pipeline test failed")
        check_report(
            private_report(args.output),
            machine_id=args.vm_machine_id,
            run_id=run_id,
            digest=digest,
            started_at_ns=started,
            ended_at_ns=time.time_ns(),
            credentials=args.credentials,
            required_cases=CASES,
        )
        print(
            json.dumps(
                {
                    "native_pipeline": "passed",
                    "helper_sha256": digest,
                    "report": str(args.output),
                    "foundation_release": "not certified",
                }
            )
        )
        return 0
    except (
        RuntimeError,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        print(
            f"[failed] provenance VM validation: {type(error).__name__}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
