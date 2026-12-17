"""Trust-boundary and rollback cases; all artifacts stay under pytest tmp_path."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil

import pytest
from aegisx_launcher.commands import CommandResult
from aegisx_launcher.installer import InstallError, InstallLayout, RealtimeInstaller, _valid_receipt
from aegisx_launcher import installer as module


class FileRunner:
    """Emulate capability proof; never invoke sudo, setcap or a native helper."""
    def __init__(self):
        self.calls = []
        self.fail = None
        self.missing = set()

    def executable_exists(self, executable):
        return executable not in self.missing

    def run(self, argv, *, cwd, timeout=None):
        self.calls.append(argv)
        if self.fail and self.fail(argv):
            return CommandResult(argv, 1, "", "synthetic failure")
        name = argv[0]
        stdout = ""
        if name == "mkdir":
            Path(argv[-1]).mkdir(parents=True, exist_ok=True)
        elif name == "install":
            if "-d" in argv:
                Path(argv[-1]).mkdir(parents=True, exist_ok=True)
            else:
                dest = Path(argv[-1]); dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(argv[-2], dest)
                mode = next((v.split("=",1)[1] for v in argv if v.startswith("--mode=")), "0755")
                dest.chmod(int(mode, 8))
        elif name == "mv":
            os.replace(argv[-2], argv[-1])
        elif name == "rm":
            for value in argv[1:]:
                if not value.startswith("-"):
                    Path(value).unlink(missing_ok=True)
        elif name == "sha256sum":
            stdout = hashlib.sha256(Path(argv[-1]).read_bytes()).hexdigest() + "  " + argv[-1]
        elif name == "getcap":
            stdout = argv[-1] + " cap_bpf,cap_perfmon=ep"
        return CommandResult(argv, 0, stdout, "")


@pytest.fixture
def rig(tmp_path):
    source = tmp_path / "helper"
    source.write_bytes(b"synthetic non-executable-by-test helper content")
    source.chmod(0o755)
    proof = tmp_path / "proof.sh"
    proof.write_text("not actually executed")
    proof.chmod(0o755)
    for name in ["test-provenance-support.py", "test-credential-support.py"]:
        (tmp_path / name).write_text("not actually executed")
        (tmp_path / name).chmod(0o600)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    layout = InstallLayout(source, tmp_path/"bin/helper", state/"realtime.json", proof,
                           state/"provenance.json")
    runner = FileRunner()
    return RealtimeInstaller(tmp_path, layout=layout, runner=runner, elevated_prefix=()), runner


def receipt(layout):
    return {"version":1,"consented_at":datetime.now(timezone.utc).isoformat(),
            "helper_path":str(layout.target), "helper_sha256":hashlib.sha256(layout.source.read_bytes()).hexdigest()}


@pytest.mark.parametrize("field,value", [
    ("version",2), ("helper_path",None), ("helper_sha256",None), ("helper_sha256","a"*63),
    ("helper_sha256","g"*64), ("helper_sha256","A"*64),
    ("consented_at",None), ("consented_at","bad"), ("consented_at","2026-01-01T00:00:00"),
])
def test_receipt_rejects_invalid_contract(rig, field, value):
    """Invalid version/path/hash/date must never confer installer consent."""
    installer, _ = rig
    payload = receipt(installer.layout); payload[field] = value
    assert not _valid_receipt(payload)


@pytest.mark.parametrize("value", [[],None,"{}",{}, {"extra":1}])
def test_receipt_rejects_wrong_shape(value):
    """Only an exact structured receipt is accepted."""
    assert not _valid_receipt(value)


@pytest.mark.parametrize("kind", ["missing","not-executable","proof-missing","proof-writable","proof-not-executable","target-directory","target-writable","backup-present"])
def test_source_preflight_fails_without_mutation(rig, kind):
    """Unsafe or unrecoverable install inputs fail before any privileged command."""
    installer, runner = rig; layout = installer.layout
    if kind == "missing": layout.source.unlink()
    elif kind == "not-executable": layout.source.chmod(0o600)
    elif kind == "proof-missing": layout.proof.unlink()
    elif kind == "proof-writable": layout.proof.chmod(0o777)
    elif kind == "proof-not-executable": layout.proof.chmod(0o600)
    else:
        layout.target.parent.mkdir(mode=0o755)
        if kind == "target-directory": layout.target.mkdir()
        elif kind == "target-writable": layout.target.write_bytes(b"old"); layout.target.chmod(0o777)
        elif kind == "backup-present": layout.backup.write_bytes(b"recovery evidence")
    with pytest.raises(InstallError): installer.install()
    assert runner.calls == []


@pytest.mark.parametrize("kind", ["missing","symlink","directory","writable","target-other","hash-other","capabilities-failed"])
def test_status_never_reports_unsafe_install_as_enabled(rig, kind, monkeypatch):
    """Status must reject missing/unsafe/mismatched helper or unverifiable capabilities."""
    installer, runner = rig; layout = installer.layout
    layout.target.parent.mkdir(); layout.target.write_bytes(layout.source.read_bytes()); layout.target.chmod(0o755)
    payload = receipt(layout)
    if kind == "missing": layout.target.unlink()
    elif kind == "symlink": layout.target.unlink(); layout.target.symlink_to(layout.source)
    elif kind == "directory": layout.target.unlink(); layout.target.mkdir()
    elif kind == "writable": layout.target.chmod(0o777)
    elif kind == "target-other": payload["helper_path"] = "/different/helper"
    elif kind == "hash-other": payload["helper_sha256"] = "0"*64
    elif kind == "capabilities-failed": runner.fail = lambda argv: argv[0] == "getcap"
    layout.receipt.write_text(json.dumps(payload))
    assert installer.status()[0] is False


@pytest.mark.parametrize("kind", ["missing","malformed","wrong-feature","wrong-version","wrong-hash","setid"])
def test_provenance_status_requires_safe_matching_consent(rig, kind):
    """Provenance consent has independent feature/version/hash and safe executable requirements."""
    installer, runner = rig; layout = installer.layout
    installer.install()
    payload = {**receipt(layout),"feature":"exec_file_provenance"}
    if kind == "malformed": layout.provenance_receipt.write_text("{")
    elif kind != "missing":
        if kind == "wrong-feature": payload["feature"] = "credential_changes"
        elif kind == "wrong-version": payload["version"] = True
        elif kind == "wrong-hash": payload["helper_sha256"] = "0"*64
        elif kind == "setid": layout.target.chmod(0o4755)
        layout.provenance_receipt.write_text(json.dumps(payload)); layout.provenance_receipt.chmod(0o644)
    assert installer.provenance_status()[0] is False


@pytest.mark.parametrize("credential,provenance", [(True,False),(False,True)])
def test_feature_install_status_and_disable_preserve_unrelated_evidence(rig, credential, provenance):
    """Feature install/disable must preserve journal and unrelated credentials under temporary prefix."""
    installer, _ = rig; layout = installer.layout
    evidence = layout.receipt.parent/"journal.sqlite3"; evidence.write_bytes(b"keep-evidence")
    installer.install(credential_consent=credential, provenance_consent=provenance)
    if provenance:
        assert installer.provenance_status()[0]
        installer.disable_provenance()
        assert not layout.provenance_receipt.exists()
    else:
        assert installer.credential_status()[0]
    installer.disable()
    assert evidence.read_bytes() == b"keep-evidence"
    assert not layout.target.exists()


@pytest.mark.parametrize("failure", ["mkdir","install","setcap","proof","activate","cleanup"])
def test_install_transaction_rolls_back_to_existing_helper(rig, failure):
    """Injected staging/activation/cleanup failure must restore old helper and receipt."""
    installer, runner = rig; layout = installer.layout
    layout.target.parent.mkdir(); layout.target.write_bytes(b"original helper"); layout.target.chmod(0o755)
    layout.receipt.write_bytes(b"original consent")
    failed = False
    def should_fail(argv):
        nonlocal failed
        match = ((failure in {"mkdir","install","setcap"} and argv[0] == failure)
                 or (failure == "proof" and argv[0] == str(layout.proof))
                 or (failure == "activate" and argv[0] == "mv" and argv[-1] == str(layout.target))
                 or (failure == "cleanup" and argv[0] == "rm" and argv[-1] == str(layout.backup)))
        if match and not failed: failed = True; return True
        return False
    runner.fail = should_fail
    with pytest.raises(InstallError): installer.install()
    assert layout.target.read_bytes() == b"original helper"
    assert layout.receipt.read_bytes() == b"original consent"
    assert not layout.staging.exists()


@pytest.mark.parametrize("kind", ["writable","symlink","directory","oversized"])
def test_provenance_snapshot_rejects_unsafe_receipt(rig, kind):
    """Untrusted provenance receipt storage must fail closed before payload use."""
    installer, _ = rig; path = installer.layout.provenance_receipt
    if kind == "directory": path.mkdir()
    elif kind == "symlink": path.symlink_to(installer.layout.source)
    else:
        path.write_bytes(b"x"*(4097 if kind == "oversized" else 1))
        path.chmod(0o666 if kind == "writable" else 0o644)
    with pytest.raises((InstallError, OSError)): installer._snapshot_provenance()


@pytest.mark.parametrize("kind", ["symlink","directory"])
def test_disable_rejects_unsafe_target_and_preserves_receipt(rig, kind):
    """Disabling refuses unsafe targets instead of deleting unrelated files."""
    installer,_ = rig; layout=installer.layout
    layout.target.parent.mkdir(); layout.receipt.write_bytes(b"keep")
    if kind == "symlink": layout.target.symlink_to(layout.source)
    else: layout.target.mkdir()
    with pytest.raises(InstallError): installer.disable()
    assert layout.receipt.read_bytes() == b"keep"


@pytest.mark.parametrize("missing", ["sync", "proof", "receipt-parent"])
def test_feature_preflight_rejects_unverifiable_install(rig, monkeypatch, missing):
    """Feature preflight cannot report success without safe proof, durable sync and receipt parent."""
    installer, runner = rig
    monkeypatch.setattr(installer,"check",lambda:(True,("base verified",)))
    if missing == "sync": runner.missing.add("sync")
    elif missing == "proof": installer.layout.provenance_proof.unlink()
    else: installer.layout.provenance_receipt.parent.chmod(0o777)
    supported,messages=installer.check_provenance()
    assert not supported and len(messages) >= 2


def test_feature_preflight_success_does_not_claim_runtime_proof(rig, monkeypatch):
    """Preflight success explicitly remains separate from native/backend runtime proof."""
    installer,_=rig
    monkeypatch.setattr(installer,"check",lambda:(True,("base verified",)))
    assert installer.check_provenance()[0]
    assert installer.check_credentials()[0]
    assert "separate" in " ".join(installer.check_provenance()[1])


@pytest.mark.parametrize("kind", ["missing","writable","directory"])
@pytest.mark.parametrize("feature", ["credential","provenance"])
def test_feature_proofs_require_safe_regular_files(rig, kind, feature):
    """Both independent feature proofs reject missing/nonregular/writable artifacts."""
    installer,_=rig
    path=installer.layout.credential_proof if feature == "credential" else installer.layout.provenance_proof
    path.unlink()
    if kind == "writable": path.write_text("x"); path.chmod(0o666)
    elif kind == "directory": path.mkdir()
    validate=installer._validate_credential_proof if feature == "credential" else installer._validate_provenance_proof
    with pytest.raises(InstallError): validate()


@pytest.mark.parametrize("kind", ["malformed","wrong-feature","boolean-version","wrong-path","wrong-hash"])
def test_credential_receipt_cannot_reuse_lifecycle_consent(rig,kind):
    """Credential status requires its own correctly typed feature receipt and matching helper."""
    installer,_=rig; installer.install()
    payload={**receipt(installer.layout),"feature":"credential_changes"}
    if kind == "wrong-feature": payload["feature"]="exec_file_provenance"
    elif kind == "boolean-version": payload["version"]=True
    elif kind == "wrong-path": payload["helper_path"]="/other/helper"
    elif kind == "wrong-hash": payload["helper_sha256"]="0"*64
    installer.layout.credential_receipt.write_text("{" if kind == "malformed" else json.dumps(payload))
    assert not installer.credential_status()[0]


def test_provenance_removal_failure_restores_previous_consent(rig):
    """A failed durable provenance removal restores the old receipt instead of silently revoking evidence."""
    installer,runner=rig; installer.install(provenance_consent=True)
    old=installer.layout.provenance_receipt.read_bytes()
    # Removal succeeds; failure occurs syncing its directory. Restore then must work.
    seen=False
    def fail_once(argv):
        nonlocal seen
        if argv[0] == "sync" and not seen: seen=True; return True
        return False
    runner.fail=fail_once
    with pytest.raises(InstallError): installer.disable_provenance()
    assert installer.layout.provenance_receipt.read_bytes() == old


@pytest.mark.parametrize("mode", ["graceful","force","already-gone","deny-term","deny-kill"])
def test_helper_shutdown_matches_inode_and_never_signals_other_processes(rig,tmp_path,monkeypatch,mode):
    """Only helper inode matches are signalled; graceful exit, races and permission failures are bounded."""
    installer,_=rig; installer.install(); target=installer.layout.target
    proc=tmp_path/"fake-proc"; proc.mkdir()
    for name in ["net",str(os.getpid()),"34567","34568"]:
        (proc/name).mkdir()
    (proc/"34567/exe").symlink_to(target)
    (proc/"34568/exe").symlink_to(installer.layout.source)  # different inode
    real_path=Path
    def fake_path(value):
        value=str(value)
        return proc if value == "/proc" else proc/value[6:] if value.startswith("/proc/") else real_path(value)
    monkeypatch.setattr(module,"Path",fake_path)
    calls=[]
    def signal(pid,sig):
        calls.append((pid,sig))
        if mode == "already-gone": raise ProcessLookupError()
        if (mode == "deny-term" and sig == 15) or (mode == "deny-kill" and sig == 9): raise PermissionError()
        if mode == "graceful":
            (proc/str(pid)/"exe").unlink(); (proc/str(pid)).rmdir()
    monkeypatch.setattr(module.os,"kill",signal)
    clock=iter([0,0,6,6])
    monkeypatch.setattr(module.time,"monotonic",lambda:next(clock,6))
    monkeypatch.setattr(module.time,"sleep",lambda _:None)
    if mode.startswith("deny"):
        with pytest.raises(InstallError): installer._stop_running_helpers(target)
    else: installer._stop_running_helpers(target)
    assert calls and all(pid == 34567 for pid,_ in calls)
    if mode == "graceful": assert calls == [(34567,15)]
    if mode == "force": assert calls == [(34567,15),(34567,9)]


def test_platform_preflight_enumerates_unsupported_conditions(rig,monkeypatch):
    """Unsupported OS/arch/kernel and absent install tools are visible, without attempting installation."""
    installer,runner=rig
    monkeypatch.setattr(module.platform,"system",lambda:"OtherOS")
    monkeypatch.setattr(module.platform,"machine",lambda:"unsupported")
    monkeypatch.setattr(module.platform,"release",lambda:"invalid")
    runner.missing.add("setcap")
    supported,messages=installer.check()
    assert not supported
    text=" ".join(messages)
    assert "unsupported OS" in text and "unsupported architecture" in text and "unsupported kernel" in text
    assert "setcap" in text and runner.calls == []


def test_missing_provenance_removal_is_idempotent(rig):
    """Removing absent provenance consent does not touch helper/evidence or execute commands."""
    installer,runner=rig
    installer.disable_provenance()
    assert not runner.calls


@pytest.mark.parametrize("scenario", ["staging-hash","staging-directory","activation-verification"])
def test_provenance_receipt_transaction_rejects_tampering(rig,monkeypatch,scenario):
    """Receipt staging hash/type and activated bytes must be verified before consent becomes authoritative."""
    installer,_=rig;layout=installer.layout
    if scenario == "staging-hash":monkeypatch.setattr(installer,"_privileged_hash",lambda _:"0"*64)
    elif scenario == "staging-directory":(layout.provenance_receipt.parent/".exec-provenance.consent-staging").mkdir()
    else:monkeypatch.setattr(installer,"_snapshot_provenance",lambda:None)
    with pytest.raises(InstallError):installer._replace_provenance(b"synthetic consent")
    assert not list(layout.receipt.parent.glob(".provenance-payload-*"))


def test_receipt_preparation_error_closes_and_removes_temporary(rig,monkeypatch):
    """A receipt write failure cannot leave a temporary consent artifact that looks authoritative."""
    installer,_=rig
    def fail(*args):raise OSError("synthetic disk failure")
    with monkeypatch.context() as patch:
        patch.setattr(module.os,"write",fail)
        with pytest.raises(OSError):installer._prepare_receipt("0"*64)
    assert not list(installer.layout.receipt.parent.glob(".realtime-consent-*"))


@pytest.mark.parametrize("digest", ["","x"*64,"a"*63,"A"*64])
def test_privileged_hash_output_must_be_exact_lowercase_sha256(rig,monkeypatch,digest):
    """An empty/truncated/nonhex/uppercase privileged digest cannot authorize helper activation."""
    installer,runner=rig
    monkeypatch.setattr(runner,"run",lambda argv,**kw:CommandResult(argv,0,digest,""))
    with pytest.raises(InstallError):installer._privileged_hash(installer.layout.source)


@pytest.mark.parametrize("caps", ["cap_bpf=ep","cap_bpf,cap_perfmon,cap_sys_admin=ep"])
def test_privileged_capability_proof_requires_exact_approved_set(rig,monkeypatch,caps):
    """Missing required capability or extra CAP_SYS_ADMIN fails closed before the helper is trusted."""
    installer,runner=rig
    monkeypatch.setattr(runner,"run",lambda argv,**kw:CommandResult(argv,0,str(installer.layout.source)+" "+caps,""))
    with pytest.raises(InstallError):installer._privileged_capabilities(installer.layout.source)


def test_provenance_consent_cannot_use_relative_destination(rig):
    """A consent destination must be absolute so working-directory changes cannot redirect trusted state."""
    from dataclasses import replace
    installer,runner=rig
    installer.layout=replace(installer.layout,provenance_receipt=Path("relative-consent.json"))
    with pytest.raises(InstallError,match="absolute"):installer._validate_provenance_path()
    assert runner.calls == []
