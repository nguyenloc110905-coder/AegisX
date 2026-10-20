import os
from dataclasses import replace
from pathlib import Path

import pytest

from aegisx_launcher.persistence_process_proof import (
    KernelSample,
    ProcessBoundaryProof,
    ProcessEvidence,
    ProcessProofError,
    _fields,
    _identity,
    validate_process_boundary,
)

GROUP = "/system.slice/system-aegisx\\x2dpersistence.slice/aegisx-persistence@0-local.service"
HOST = (("user", "user:[100]"), ("pid", "pid:[101]"), ("mnt", "mnt:[102]"), ("net", "net:[103]"))


def sample(scanner: bool) -> KernelSample:
    pid, ppid, start = (402, 401, 9002) if scanner else (401, 1, 9001)
    # /proc/stat: fields 3..22, with spaces and ')' inside comm to test parsing.
    stat = f"{pid} (aegisx ) fixture) S {ppid} " + "0 " * 17 + f"{start} 0 0\n"
    caps = "0000000000000004" if scanner else "0000000000000000"
    status = (
        f"Name:\taegisx\nPid:\t{pid}\nPPid:\t{ppid}\nUid:\t0\t0\t0\t0\n"
        f"NSpid:\t{pid}" + ("\t1" if scanner else "") + "\n"
        "Threads:\t1\nCapInh:\t0000000000000000\n"
        f"CapPrm:\t{caps}\nCapEff:\t{caps}\nCapBnd:\t{caps}\n"
        "CapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n"
    )
    return KernelSample(
        stat=stat,
        status=status,
        cgroup=f"0::{GROUP}\n",
        namespaces=(
            ("user", "user:[100]"),
            ("pid", "pid:[201]" if scanner else "pid:[101]"),
            ("mnt", "mnt:[202]"),
            ("net", "net:[203]"),
        ),
        fd_targets=((3, "socket:[777]" if scanner else "/run/aegisx-persistence/rate"),),
        fdinfo="pos:\t0\nflags:\t02000002\nmnt_id:\t11\nino:\t777\n"
        if scanner
        else "pos:\t64\nflags:\t02000002\nmnt_id:\t30\nino:\t888\n",
    )


def prove(supervisor: ProcessEvidence, scanner: ProcessEvidence) -> ProcessBoundaryProof:
    return validate_process_boundary(
        supervisor,
        scanner,
        host_namespaces=HOST,
        expected_cgroup=GROUP,
        admission_inode=888,
        admission_mount_id=30,
    )


def evidence(scanner: bool) -> ProcessEvidence:
    original = sample(scanner)
    return ProcessEvidence(original, original)


def test_two_roles_with_stable_kernel_identity_match_approved_posthandoff_profile() -> None:
    result = prove(evidence(False), evidence(True))
    assert result == ProcessBoundaryProof(401, 9001, 402, 9002, GROUP)
    # Partial process evidence must not masquerade as the installer's str digest.
    assert not isinstance(result, str)


@pytest.mark.parametrize("scanner", [False, True])
@pytest.mark.parametrize(
    "old,new",
    [
        ("Uid:\t0\t0\t0\t0", "Uid:\t1000\t1000\t1000\t1000"),
        ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
        ("Seccomp:\t2", "Seccomp:\t0"),
        ("Threads:\t1", "Threads:\t2"),
        ("CapAmb:\t0000000000000000", "CapAmb:\t0000000000200000"),
        ("CapInh:\t0000000000000000", "CapInh:\t0000000000200000"),
    ],
)
def test_privilege_or_confinement_mismatch_is_not_proof(scanner: bool, old: str, new: str) -> None:
    bad = replace(sample(scanner), status=sample(scanner).status.replace(old, new))
    subject = ProcessEvidence(bad, bad)
    with pytest.raises(ProcessProofError):
        prove(evidence(False) if scanner else subject, subject if scanner else evidence(True))


@pytest.mark.parametrize("field", ["CapPrm", "CapEff", "CapBnd"])
@pytest.mark.parametrize("scanner", [False, True])
def test_extra_or_missing_capability_in_any_set_is_rejected(field: str, scanner: bool) -> None:
    original = sample(scanner)
    expected = "0000000000000004" if scanner else "0000000000000000"
    bad = replace(
        original,
        status=original.status.replace(f"{field}:\t{expected}", f"{field}:\t0000000000200004"),
    )
    subject = ProcessEvidence(bad, bad)
    with pytest.raises(ProcessProofError):
        prove(evidence(False) if scanner else subject, subject if scanner else evidence(True))


def test_pid_reuse_between_observations_is_rejected() -> None:
    original = sample(True)
    after = replace(original, stat=original.stat.replace("9002", "9003"))
    with pytest.raises(ProcessProofError):
        prove(evidence(False), ProcessEvidence(original, after))


def test_wrong_parent_cannot_be_joined_to_supervisor_by_cgroup_alone() -> None:
    original = sample(True)
    other = replace(
        original,
        stat=original.stat.replace("S 401 ", "S 400 "),
        status=original.status.replace("PPid:\t401", "PPid:\t400"),
    )
    with pytest.raises(ProcessProofError):
        prove(evidence(False), ProcessEvidence(other, other))


@pytest.mark.parametrize("field", ["stat", "status", "cgroup", "fdinfo"])
def test_missing_or_oversized_evidence_is_not_empty_success(field: str) -> None:
    for value in ("", "x" * 65537):
        original = replace(sample(True), **{field: value})
        with pytest.raises(ProcessProofError):
            prove(evidence(False), ProcessEvidence(original, original))


@pytest.mark.parametrize("state", ["Z", "X", "RS", "", "?"])
def test_dead_or_malformed_process_state_is_rejected(state: str) -> None:
    original = sample(True)
    bad = replace(original, stat=original.stat.replace(") S ", f") {state} "))
    with pytest.raises(ProcessProofError):
        prove(evidence(False), ProcessEvidence(bad, bad))


@pytest.mark.parametrize("kind", ["duplicate", "missing", "wrong-pid", "bad-namespace-pid"])
def test_conflicting_or_incomplete_status_cannot_pass(kind: str) -> None:
    original = sample(True)
    status = {
        "duplicate": original.status + "CapEff:\t0000000000000004\n",
        "missing": original.status.replace("CapEff:\t0000000000000004\n", ""),
        "wrong-pid": original.status.replace("Pid:\t402\n", "Pid:\t403\n"),
        "bad-namespace-pid": original.status.replace("NSpid:\t402\t1", "NSpid:\t402\t2"),
    }[kind]
    bad = replace(original, status=status)
    with pytest.raises(ProcessProofError):
        prove(evidence(False), ProcessEvidence(bad, bad))


@pytest.mark.parametrize(
    "name,value",
    [
        ("mnt", "mnt:[102]"),
        ("net", "net:[103]"),
        ("user", "user:[999]"),
        ("pid", "pid:[101]"),
        ("mnt", "net:[202]"),
    ],
)
def test_shared_host_or_mistyped_namespace_is_not_isolation(name: str, value: str) -> None:
    original = sample(True)
    bad = replace(
        original,
        namespaces=tuple((key, value if key == name else old) for key, old in original.namespaces),
    )
    with pytest.raises(ProcessProofError):
        prove(evidence(False), ProcessEvidence(bad, bad))


@pytest.mark.parametrize("kind", ["missing", "duplicate", "changed"])
def test_incomplete_or_changed_namespace_inventory_is_rejected(kind: str) -> None:
    original = sample(True)
    links = original.namespaces
    bad_links = {
        "missing": links[:-1],
        "duplicate": (*links[:-1], links[0]),
        "changed": (*links[:-1], ("net", "net:[204]")),
    }[kind]
    bad = replace(original, namespaces=bad_links)
    with pytest.raises(ProcessProofError):
        prove(evidence(False), ProcessEvidence(original, bad))


@pytest.mark.parametrize(
    "targets",
    [
        (),
        ((3, "/"),),
        ((3, "anon_inode:[pidfd]"),),
        ((3, "socket:[778]"),),
        ((3, "socket:[777]"), (4, "/etc")),
        ((4, "socket:[777]"),),
    ],
)
def test_scanner_cannot_retain_outside_or_unidentified_descriptors(
    targets: tuple[tuple[int, str], ...],
) -> None:
    bad = replace(sample(True), fd_targets=targets)
    with pytest.raises(ProcessProofError):
        prove(evidence(False), ProcessEvidence(bad, bad))


@pytest.mark.parametrize("flags", ["02", "02000000", "012000002", "02000008", "-2"])
def test_missing_cloexec_path_or_invalid_access_flags_are_rejected(flags: str) -> None:
    original = sample(True)
    bad = replace(original, fdinfo=original.fdinfo.replace("02000002", flags))
    with pytest.raises(ProcessProofError):
        prove(evidence(False), ProcessEvidence(bad, bad))


@pytest.mark.parametrize(
    "field,old,new",
    [
        ("fdinfo", "ino:\t888", "ino:\t889"),
        ("fdinfo", "mnt_id:\t30", "mnt_id:\t31"),
        ("fdinfo", "ino:\t888\n", ""),
    ],
)
def test_admission_path_alone_does_not_prove_the_retained_file(
    field: str,
    old: str,
    new: str,
) -> None:
    original = sample(False)
    bad = replace(original, **{field: getattr(original, field).replace(old, new)})
    with pytest.raises(ProcessProofError):
        prove(ProcessEvidence(bad, bad), evidence(True))


@pytest.mark.parametrize(
    "group",
    ["0::/foreign.service\n", "1:name=systemd:" + GROUP + "\n", f"0::{GROUP}\n0::{GROUP}\n"],
)
def test_foreign_legacy_or_duplicate_cgroup_membership_is_rejected(group: str) -> None:
    bad = replace(sample(True), cgroup=group)
    with pytest.raises(ProcessProofError):
        prove(evidence(False), ProcessEvidence(bad, bad))


@pytest.mark.parametrize(
    "group",
    [
        "/system.slice/ssh.service",
        "/system.slice/../aegisx-persistence@x.service",
        "/system.slice/aegisx-persistence@x.service\n",
        "",
    ],
)
def test_caller_cannot_substitute_an_arbitrary_unit_as_expected_group(group: str) -> None:
    with pytest.raises(ProcessProofError):
        validate_process_boundary(
            evidence(False),
            evidence(True),
            host_namespaces=HOST,
            expected_cgroup=group,
            admission_inode=888,
            admission_mount_id=30,
        )


def test_kernel_stat_identity_and_fdinfo_parsers_accept_real_local_proc_data(
    tmp_path: Path,
) -> None:
    # Characterize proc layout using our own process/file, not a privileged helper.
    pid, parent, start = _identity(Path("/proc/self/stat").read_text())
    assert (pid, parent) == (os.getpid(), os.getppid())
    assert start > 0
    with (tmp_path / "harmless").open("wb") as stream:
        raw = Path(f"/proc/self/fdinfo/{stream.fileno()}").read_text()
        values = _fields(raw, frozenset({"flags", "mnt_id", "ino"}))
        assert int(values["ino"]) == os.fstat(stream.fileno()).st_ino
        assert int(values["mnt_id"]) > 0
        assert int(values["flags"], 8) & os.O_CLOEXEC
