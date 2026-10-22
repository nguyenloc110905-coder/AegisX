"""Literal native-wire fixtures are partial observations, never installed acceptance."""

import copy
import json
import stat
from dataclasses import asdict

import pytest
from test_persistence_process_proof import GROUP, HOST, sample

from aegisx_launcher import persistence_verification as verification


def native_report() -> dict[str, object]:
    def row(path: str, inode: int, mount: int, mode: int) -> dict[str, object]:
        return dict(
            path=path,
            device_major=0,
            device_minor=10,
            inode=inode,
            mode=mode,
            uid=0,
            gid=0,
            size=0,
            mount_id=mount,
            readonly=True,
            mount_flags=15,
            filesystem_type=0x01021994,
        )

    directories = [
        ".",
        "etc",
        "etc/systemd",
        "proc",
        "proc/1",
        "proc/1/fd",
        "proc/sys",
        "proc/sys/kernel",
        "proc/sys/kernel/random",
    ]
    view = [
        row(path, index + 1, 50, stat.S_IFDIR | 0o755) for index, path in enumerate(directories)
    ]
    view += [
        row("proc/self", 20, 50, stat.S_IFLNK | 0o777),
        row("proc/sys/kernel/random/boot_id", 21, 50, stat.S_IFREG | 0o444),
        row("proc/1/status", 22, 51, stat.S_IFREG | 0o444),
        row("proc/1/fd/3", 23, 52, stat.S_IFLNK | 0o777),
    ]
    for item in view:
        if item["path"] == "proc/1/fd":
            item["mount_id"] = 52
        if item["path"] in {"proc/1/fd", "proc/1/fd/3", "proc/1/status"}:
            item["filesystem_type"] = 0x9FA0
    sources = [
        row("etc/systemd/system", 100, 60, stat.S_IFDIR | 0o755),
        row("etc/crontab", 101, 61, stat.S_IFREG | 0o644),
        row("etc/cron.d", 102, 62, stat.S_IFDIR | 0o755),
    ]
    view.extend(copy.deepcopy(sources))
    return dict(
        version=2,
        profile_version=2,
        unit_policy=strict_policy(),
        outcome="ACQUIRED",
        acquisition_only=True,
        boot_id="11111111-1111-4111-8111-111111111111",
        started_boottime_ns=1_000_000_000,
        observed_boottime_ns=1_100_000_000,
        collector_sha256="a" * 64,
        verifier_sha256="b" * 64,
        selected=dict(
            name=GROUP.rsplit("/", 1)[1],
            fragment="/etc/systemd/system/aegisx-persistence@.service",
            drop_ins=[],
            main_pid=401,
            invocation=[1] * 16,
            cgroup=GROUP,
            active="active",
        ),
        supervisor=dict(before=asdict(sample(False)), after=asdict(sample(False))),
        scanner=dict(before=asdict(sample(True)), after=asdict(sample(True))),
        private_view=view,
        scanner_mountinfo=None,
        supervisor_mountinfo=None,
        admission=row("run/aegisx-persistence/rate", 888, 30, stat.S_IFREG | 0o600),
        sources_before=sources,
        sources_after=copy.deepcopy(sources),
        host_namespaces=HOST,
    )


def decode(report: dict[str, object]) -> object:
    return verification.decode_acquisition(
        json.dumps(report).encode(),
        expected=verification.ExpectedRelease(
            "a" * 64, "b" * 64, "11111111-1111-4111-8111-111111111111", 900_000_000
        ),
        now_ns=1_200_000_000,
    )


def test_native_observation_is_typed_partial_proof_not_installer_digest() -> None:
    result = decode(native_report())
    assert isinstance(result, verification.AcquisitionProof)
    assert result.processes.scanner_pid == 402
    assert not isinstance(result, str)
    assert result.unavailable_sources == ()


def strict_policy() -> dict[str, object]:
    return dict(
        id="systemd-strict-v1",
        version=1,
        drop_ins=[],
        effective={
            "Type": "exec",
            "Restart": "no",
            "KillMode": "control-group",
            "SendSIGKILL": True,
            "KillSignal": 9,
            "FinalKillSignal": 9,
            "WatchdogSignal": 9,
            "TimeoutStartFailureMode": "kill",
            "TimeoutStopFailureMode": "kill",
            "TimeoutStartUSec": 8000000,
            "RuntimeMaxUSec": 8000000,
            "TimeoutStopUSec": 1000,
            "TimeoutAbortUSec": 1000,
            "LimitCORE": 0,
            "LimitCORESoft": 0,
        },
    )


def test_v2_strict_policy_has_explicit_effective_settings() -> None:
    report = native_report()
    report.update(version=2, profile_version=2, unit_policy=strict_policy())
    proof = decode(report)
    assert proof.policy_id == "systemd-strict-v1"


def reviewed_policy_report() -> dict[str, object]:
    report = json.loads(json.dumps(native_report()))
    path = "/usr/lib/systemd/system/service.d/10-timeout-abort.conf"
    report["selected"]["drop_ins"] = [path]
    policy = report["unit_policy"]
    policy["id"] = "fedora-stop-abort-v1"
    policy["effective"]["TimeoutStopFailureMode"] = "abort"
    policy["drop_ins"] = [
        dict(
            path=path,
            sha256="ae6b234f92bc22f1201a7572b59b454c9809f33c80d13f361b9674e1801acc37",
            dev=10,
            inode=100,
            mode=stat.S_IFREG | 0o644,
            uid=0,
            gid=0,
            nlink=1,
            size=596,
            mtime_ns=1000000000,
            ctime_ns=1000000000,
        )
    ]
    return report


def test_reviewed_override_requires_bound_file_and_effective_policy() -> None:
    assert decode(reviewed_policy_report()).policy_id == "fedora-stop-abort-v1"


@pytest.mark.parametrize(
    "field,value",
    [
        ("path", "/untrusted/10-timeout-abort.conf"),
        ("sha256", "0" * 64),
        ("uid", 1000),
        ("gid", 1000),
        ("nlink", 2),
        ("inode", 0),
        ("mode", stat.S_IFREG | 0o666),
        ("mode", stat.S_IFLNK | 0o644),
        ("size", 4097),
        ("size", -1),
        ("mtime_ns", True),
        ("ctime_ns", "1"),
    ],
)
def test_reviewed_override_rejects_untrusted_identity(field: str, value: object) -> None:
    report = reviewed_policy_report()
    report["unit_policy"]["drop_ins"][0][field] = value
    with pytest.raises(verification.VerificationRejected):
        decode(report)


@pytest.mark.parametrize(
    "field,value",
    [
        ("WatchdogSignal", 6),
        ("FinalKillSignal", 15),
        ("SendSIGKILL", 1),
        ("TimeoutAbortUSec", 90000000),
        ("RuntimeMaxUSec", 9000000),
        ("KillSignal", 9.0),
        ("LimitCORE", False),
        ("Restart", "always"),
    ],
)
def test_reviewed_effective_settings_are_exact_typed_evidence(field: str, value: object) -> None:
    report = reviewed_policy_report()
    report["unit_policy"]["effective"][field] = value
    with pytest.raises(verification.VerificationRejected):
        decode(report)


@pytest.mark.parametrize("mutation", ["version", "missing", "extra", "duplicate", "mismatch"])
def test_policy_downgrade_missing_or_incoherent_evidence_is_rejected(mutation: str) -> None:
    report = reviewed_policy_report()
    if mutation == "version":
        report["version"] = report["profile_version"] = 1
    elif mutation == "missing":
        del report["unit_policy"]["effective"]["WatchdogSignal"]
    elif mutation == "extra":
        report["unit_policy"]["effective"]["extra"] = True
    elif mutation == "duplicate":
        report["selected"]["drop_ins"] *= 2
    else:
        report["unit_policy"]["id"] = "systemd-strict-v1"
    with pytest.raises(verification.VerificationRejected):
        decode(report)


@pytest.mark.parametrize(
    "field,value",
    [
        ("collector_sha256", "c" * 64),
        ("verifier_sha256", "c" * 64),
        ("boot_id", "22222222-2222-4222-8222-222222222222"),
        ("version", True),
        ("profile_version", 1),
        ("acquisition_only", False),
        ("started_boottime_ns", 800_000_000),
        ("observed_boottime_ns", 1_300_000_000),
    ],
)
def test_wrong_release_profile_boot_or_interval_is_refused(field: str, value: object) -> None:
    report = native_report()
    report[field] = value
    with pytest.raises(verification.VerificationRejected):
        decode(report)


@pytest.mark.parametrize(
    "mutation",
    ["writable", "extra_path", "nested_mount", "source", "fd", "pid", "override", "duplicate"],
)
def test_forged_or_incoherent_boundary_is_refused(mutation: str) -> None:
    report = json.loads(json.dumps(native_report()))
    if mutation == "writable":
        report["private_view"][0]["readonly"] = False
    elif mutation == "extra_path":
        report["private_view"].append({**report["private_view"][0], "path": "root"})
    elif mutation == "nested_mount":
        report["private_view"][1]["mount_id"] = 900
    elif mutation == "source":
        report["private_view"][-1]["inode"] = 999
    elif mutation == "fd":
        report["scanner"]["after"]["fd_targets"].append([4, "/etc/shadow"])
    elif mutation == "pid":
        report["selected"]["main_pid"] = 999
    elif mutation == "override":
        report["selected"]["drop_ins"] = ["/usr/lib/systemd/system/service.d/override.conf"]
    elif mutation == "duplicate":
        report["private_view"].append(report["private_view"][0])
    with pytest.raises(verification.VerificationRejected):
        decode(report)


def test_missing_source_is_explicit_not_a_proven_empty_scope() -> None:
    report = json.loads(json.dumps(native_report()))
    for key in ["sources_before", "sources_after"]:
        report[key][-1] = {"path": "etc/cron.d", "identity_unavailable": True}
    result = decode(report)
    assert result.unavailable_sources == ("etc/cron.d",)


def test_missing_required_fields_and_duplicate_json_keys_are_refused() -> None:
    report = native_report()
    del report["host_namespaces"]
    with pytest.raises(verification.VerificationRejected):
        decode(report)
    with pytest.raises(verification.VerificationRejected):
        verification.decode_acquisition(
            b'{"version":1,"version":1}',
            expected=verification.ExpectedRelease(
                "a" * 64, "b" * 64, "11111111-1111-4111-8111-111111111111", 900_000_000
            ),
            now_ns=1_200_000_000,
        )


@pytest.mark.parametrize(
    "path,mode",
    [
        ("etc/crontab", stat.S_IFDIR | 0o755),
        ("etc/cron.d", stat.S_IFREG | 0o644),
        ("etc/systemd/system", stat.S_IFREG | 0o644),
    ],
)
def test_unavailable_source_still_requires_the_fixed_private_placeholder_type(
    path: str,
    mode: int,
) -> None:
    report = json.loads(json.dumps(native_report()))
    for key in ("sources_before", "sources_after"):
        report[key] = [
            ({"path": path, "identity_unavailable": True} if row["path"] == path else row)
            for row in report[key]
        ]
    for row in report["private_view"]:
        if row["path"] == path:
            row["mode"] = mode
    with pytest.raises(verification.VerificationRejected):
        decode(report)
