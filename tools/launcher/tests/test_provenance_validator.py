import importlib.util
import stat
import struct
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[3]


def validator():
    path = ROOT / "scripts/validate-exec-provenance-safely.py"
    assert path.exists(), "bounded native provenance validator is missing"
    spec = importlib.util.spec_from_file_location("provenance_validator", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def identity():
    return dict(
        expected="a" * 32,
        actual="a" * 32,
        uid=1000,
        euid=1000,
        virtual_machine=True,
        marker_uid=0,
        marker_mode=stat.S_IFREG | 0o644,
        marker="purpose=exec-provenance-native-proof\napproved_by=user\n"
        f"disposable=true\nmachine_id={'a' * 32}\n",
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"actual": "b" * 32},
        {"uid": 0, "euid": 0},
        {"euid": 0},
        {"virtual_machine": False},
        {"marker_uid": 1000},
        {"marker_mode": stat.S_IFLNK | 0o644},
        {"marker_mode": stat.S_IFREG | 0o666},
        {"marker": "disposable=true\n"},
        {"marker": identity()["marker"] + "disposable=false\n"},
    ],
)
def test_authorization_rejects_host_root_wrong_identity_and_ambiguous_marker(changes):
    with pytest.raises(RuntimeError):
        validator().check_identity(**{**identity(), **changes})


def test_exact_owned_vm_authorization_is_accepted():
    validator().check_identity(**identity())


@pytest.mark.parametrize("budget", [0, -1, 129, True, 1.5, None])
def test_unbounded_or_invalid_fixture_budget_is_rejected(budget):
    with pytest.raises(RuntimeError):
        validator().check_budget(budget)


def report():
    return {
        "machine_id": "a" * 32,
        "run_id": "b" * 32,
        "helper_sha256": "c" * 64,
        "generated_at_ns": 11,
        "native_capture": True,
        "protocol_version": 3,
        "provenance_state": "active",
        "credentials_requested": False,
        "lost": 0,
        "journal_reopen_exact": True,
        "local_replay_idempotent": True,
        "offline_refusal_preserved": True,
        "backend_replay_idempotent": True,
        "pending_after_delivery": 0,
        "case_results": {"elf": True},
    }


def check(data):
    validator().check_report(
        data,
        machine_id="a" * 32,
        run_id="b" * 32,
        digest="c" * 64,
        started_at_ns=10,
        ended_at_ns=12,
        credentials=False,
        required_cases={"elf"},
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"native_capture": False},
        {"native_capture": 1},
        {"protocol_version": 2},
        {"generated_at_ns": 9},
        {"generated_at_ns": 13},
        {"run_id": "d" * 32},
        {"helper_sha256": "d" * 64},
        {"lost": 1},
        {"lost": False},
        {"provenance_state": "unavailable"},
        {"journal_reopen_exact": False},
        {"backend_replay_idempotent": False},
        {"offline_refusal_preserved": False},
        {"pending_after_delivery": 1},
        {"case_results": {}},
        {"case_results": {"elf": 1}},
        {"credentials_requested": True},
    ],
)
def test_missing_pipeline_failure_or_stale_report_cannot_be_counted_as_acceptance(changes):
    with pytest.raises(RuntimeError):
        check({**report(), **changes})


def test_complete_fresh_report_and_required_case_are_accepted():
    check(deepcopy(report()))


def test_output_must_be_private_and_never_reused(tmp_path):
    module = validator()
    private = tmp_path / "reports"
    private.mkdir(mode=0o700)
    output = private / "proof.json"
    module.check_output(output)
    output.write_text("old proof")
    with pytest.raises(RuntimeError):
        module.check_output(output)
    private.chmod(0o755)
    with pytest.raises(RuntimeError):
        module.check_output(private / "new.json")


def test_untrusted_helper_is_refused_before_native_test_execution(tmp_path, monkeypatch):
    module = validator()
    monkeypatch.setattr(module, "authorize", lambda machine_id: None)
    helper = tmp_path / "not-a-capability-helper"
    helper.write_bytes(b"not an ELF")
    helper.chmod(0o700)

    def no_execution(*args, **kwargs):
        raise AssertionError("untrusted helper must not reach native execution")

    monkeypatch.setattr(module.subprocess, "run", no_execution)
    assert (
        module.main(
            [
                "--vm-machine-id",
                "a" * 32,
                "--helper",
                str(helper),
                "--output",
                str(tmp_path / "report.json"),
                "--api-url",
                "http://127.0.0.1:58039",
            ]
        )
        == 1
    )


@pytest.mark.parametrize(
    "magic,low,high",
    [
        (0x02000001, 1 << 21, 0xC0),  # CAP_SYS_ADMIN is never part of this ceiling.
        (0x02000001, 0, 0xC1),
        (0x02000000, 0, 0xC0),  # effective flag missing
    ],
)
def test_exact_capability_parser_rejects_wrong_ceiling(monkeypatch, magic, low, high):
    proof = validator().load_proof()
    # Trust ancestry/ELF modes are real; only the unavailable test xattr is a
    # boundary double. Never grant any capabilities to /usr/bin/true.
    monkeypatch.setattr(
        proof.os, "getxattr", lambda path, key: struct.pack("<5I", magic, low, 0, high, 0)
    )
    with pytest.raises(RuntimeError, match="capability ceiling"):
        # Resolve symlinks: on Debian/Ubuntu 24.04 /usr/bin/true is a symlink to
        # the multi-call coreutils binary, which validate_helper rejects as non-regular.
        proof.validate_helper(Path("/usr/bin/true").resolve())
