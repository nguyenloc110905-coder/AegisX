"""Consent UI/CLI control flow with fake installer; no native capture is activated."""
from pathlib import Path
from types import SimpleNamespace
import pytest
from aegisx_launcher.installer import InstallError
from aegisx_launcher.credentials import CredentialManager
from aegisx_launcher.provenance import ProvenanceManager
from aegisx_launcher.realtime import RealtimeManager
from aegisx_launcher.service import ServiceManager,ServiceError
from aegisx_launcher import service


def fake_installer(tmp_path,enabled=True):
    check=lambda:(enabled,("synthetic preflight",))
    return SimpleNamespace(check=check,status=check,check_credentials=check,credential_status=check,
        check_provenance=check,provenance_status=check,install=lambda **kw:None,disable=lambda:None,
        disable_provenance=lambda:None,layout=SimpleNamespace(credential_receipt=tmp_path/"consent.json"))


@pytest.mark.parametrize("kind", ["credential","provenance"])
@pytest.mark.parametrize("enabled", [True,False])
def test_feature_check_and_status_are_explicit(tmp_path,kind,enabled):
    """Check and status return actual prerequisite/consent availability without activating capture."""
    cls=CredentialManager if kind == "credential" else ProvenanceManager
    obj=cls(tmp_path,installer=fake_installer(tmp_path,enabled))
    assert obj.check() == (0 if enabled else 1)
    assert obj.status() == (0 if enabled else 1)


@pytest.mark.parametrize("kind", ["credential","provenance"])
@pytest.mark.parametrize("answer,expected", [("",False),("no",False),("enable",True)])
def test_feature_confirmation_has_no_default(tmp_path,kind,answer,expected):
    """Interactive consent requires the exact action; empty/no response never grants consent."""
    cls=CredentialManager if kind == "credential" else ProvenanceManager
    obj=cls(tmp_path,installer=fake_installer(tmp_path),input_fn=lambda _:answer)
    assert obj._confirm("enable",False,True) is expected
    assert not obj._confirm("enable",False,False)


@pytest.mark.parametrize("kind", ["credential","provenance"])
@pytest.mark.parametrize("scenario", ["override","preflight","install-failure","restore-failure","success"])
def test_feature_activation_is_atomic_and_preserves_previous_environment(tmp_path,monkeypatch,kind,scenario):
    """Activation refuses overridden/unsupported state; failed install restores exact prior .env or reports recovery."""
    env=tmp_path/".env"; env.write_bytes(b"OTHER=preserve\n"); env.chmod(0o600)
    for name in ["AEGISX_REALTIME_MODE","AEGISX_CREDENTIAL_TELEMETRY","AEGISX_EXEC_PROVENANCE"]:
        monkeypatch.delenv(name,raising=False)
    installer=fake_installer(tmp_path,scenario != "preflight")
    cls=CredentialManager if kind == "credential" else ProvenanceManager
    obj=cls(tmp_path,installer=installer)
    if scenario == "override": monkeypatch.setenv("AEGISX_REALTIME_MODE","off")
    if scenario in {"install-failure","restore-failure"}:
        def fail(**kw): raise InstallError("synthetic install failure")
        installer.install=fail
    if scenario == "restore-failure":
        target=obj if kind == "credential" else obj._environment
        def fail_restore(*a): raise OSError("synthetic restore failure")
        monkeypatch.setattr(target,"_restore_environment",fail_restore)
    result=obj.enable(confirmed=True,interactive=False)
    assert result == (0 if scenario == "success" else 1)
    if scenario in {"override","preflight","install-failure"}:
        assert env.read_bytes() == b"OTHER=preserve\n"


@pytest.mark.parametrize("kind", ["credential","provenance"])
def test_feature_disable_refuses_unsafe_environment(tmp_path,kind):
    """Disabling a feature must not follow or modify an unsafe environment file."""
    env=tmp_path/".env"; env.write_text("keep"); env.chmod(0o666)
    cls=CredentialManager if kind == "credential" else ProvenanceManager
    obj=cls(tmp_path,installer=fake_installer(tmp_path))
    assert obj.disable(confirmed=True,interactive=False) == 1
    assert env.read_text() == "keep"


@pytest.mark.parametrize("scenario", ["disabled","mode-off","mode-auto"])
def test_realtime_status_reflects_configuration(tmp_path,monkeypatch,scenario):
    """Installed helper does not imply enabled runtime when polling is explicitly selected."""
    monkeypatch.setenv("AEGISX_REALTIME_MODE","auto" if scenario == "mode-auto" else "off")
    obj=RealtimeManager(tmp_path,installer=fake_installer(tmp_path,scenario != "disabled"))
    assert obj.status() == (0 if scenario == "mode-auto" else 1)


@pytest.mark.parametrize("scenario", ["unsupported","install-failure","configuration-failure"])
def test_realtime_enable_failure_does_not_claim_activation(tmp_path,monkeypatch,scenario):
    """Preflight/install/config failures surface as failure and roll back installed helper when needed."""
    monkeypatch.delenv("AEGISX_REALTIME_MODE",raising=False)
    installer=fake_installer(tmp_path,scenario != "unsupported"); disabled=[]
    installer.disable=lambda:disabled.append(True)
    obj=RealtimeManager(tmp_path,installer=installer)
    def fail(*a,**kw): raise InstallError("synthetic")
    if scenario == "install-failure": installer.install=fail
    if scenario == "configuration-failure": monkeypatch.setattr(obj,"_set_mode",fail)
    assert obj.enable(confirmed=True,interactive=False) == 1
    if scenario == "configuration-failure": assert disabled == [True]


@pytest.mark.parametrize("scenario", ["install-error","filesystem-error"])
def test_realtime_disable_failure_is_reported(tmp_path,monkeypatch,scenario):
    """Removal/configuration failures return nonzero without a false successful handoff."""
    obj=RealtimeManager(tmp_path,installer=fake_installer(tmp_path))
    def fail(*a): raise InstallError("synthetic") if scenario == "install-error" else OSError("synthetic")
    monkeypatch.setattr(obj,"_set_mode",fail)
    assert obj.disable(confirmed=True,interactive=False) == 1


@pytest.mark.parametrize("scenario", ["ok","not-installed","interrupted","journal-error"])
def test_service_journal_automation_exit_codes(tmp_path,monkeypatch,scenario):
    """Journal automation preserves command status, handles interruption and refuses unowned services."""
    obj=ServiceManager(tmp_path,home=tmp_path)
    def preflight(**kw):
        if scenario == "not-installed": raise ServiceError("not owned")
        return {}
    monkeypatch.setattr(obj,"_preflight",preflight)
    def call(*a,**kw):
        if scenario == "interrupted": raise KeyboardInterrupt()
        if scenario == "journal-error": raise OSError("missing journal")
        return 7
    monkeypatch.setattr(service.subprocess,"call",call)
    assert obj.logs(follow=True) == {"ok":7,"not-installed":1,"interrupted":130,"journal-error":1}[scenario]
