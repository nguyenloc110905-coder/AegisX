"""Dependency failures must be visible and must not remove unrelated runtime state."""
from pathlib import Path
from types import SimpleNamespace
import hashlib
import os
import stat
import urllib.error
import pytest
from aegisx_launcher.commands import CommandResult
from aegisx_launcher.compose import ComposeProvider
from aegisx_launcher.runtime import AegisXRuntime, _probe_url
from aegisx_launcher.realtime import RealtimeManager
from aegisx_launcher.installer import InstallError
from aegisx_launcher.service import ServiceManager, ServiceError, _quote
from aegisx_launcher import runtime, service


class Runner:
    def __init__(self, codes=(), missing=()):
        self.codes=iter(codes); self.missing=set(missing); self.calls=[]
    def executable_exists(self,name): return name not in self.missing
    def run(self,argv,*,cwd,timeout=None):
        self.calls.append(argv)
        code=next(self.codes,0)
        if isinstance(code,BaseException): raise code
        return CommandResult(argv,code,"synthetic output","synthetic diagnostic" if code else "")


@pytest.mark.parametrize("status,expected", [(199,False),(200,True),(299,True),(300,False)])
def test_readiness_http_status_boundaries(monkeypatch,status,expected):
    """Only 2xx readiness responses qualify; no external HTTP is performed."""
    class Response:
        def __enter__(self): return self
        def __exit__(self,*args): pass
    response=Response(); response.status=status
    monkeypatch.setattr(runtime.urllib.request,"urlopen",lambda *a,**k:response)
    assert _probe_url("http://localhost/test") is expected


def test_readiness_connection_failure_is_false(monkeypatch):
    """Connection errors become an unavailable result rather than a false ready signal."""
    def fail(*a,**k): raise urllib.error.URLError("synthetic")
    monkeypatch.setattr(runtime.urllib.request,"urlopen",fail)
    assert not _probe_url("http://localhost/test")


@pytest.mark.parametrize("command", ["doctor","data_status","local_data_status","local_verify"])
def test_missing_uv_refuses_commands_without_side_effects(tmp_path,command):
    """Absent uv must stop before creating containers or executing maintenance."""
    runner=Runner(missing={"uv"})
    obj=AegisXRuntime(tmp_path,tmp_path/".env",runner=runner,providers=())
    assert getattr(obj,command)() == 1
    assert runner.calls == []


@pytest.mark.parametrize("command", ["doctor","data_status","stop"])
def test_missing_compose_is_visible(tmp_path,command):
    """No provider is a reported failure rather than an implicit success."""
    runner=Runner(); obj=AegisXRuntime(tmp_path,tmp_path/".env",runner=runner,providers=())
    assert getattr(obj,command)() == 1
    assert not runner.calls


@pytest.mark.parametrize("raw,expected", [
    ("# comment\nignored\nOTHER=x\nAEGISX_ENV='development' # note\n","development"),
    ("AEGISX_ENV='unterminated\n",""),("AEGISX_ENV=two words\n",""),("OTHER=1\n","development"),
])
def test_environment_parsing_does_not_guess_ambiguous_values(tmp_path,monkeypatch,raw,expected):
    """Quoted/commented values parse; malformed or multiword selected environment is invalid."""
    monkeypatch.delenv("AEGISX_ENV",raising=False); monkeypatch.delenv("AEGISX_ENVIRONMENT",raising=False)
    env=tmp_path/".env"; env.write_text(raw)
    assert AegisXRuntime(tmp_path,env)._selected_environment() == expected


def test_missing_environment_file_has_no_selected_environment(tmp_path,monkeypatch):
    """Missing environment file is not permission to reset data."""
    monkeypatch.delenv("AEGISX_ENV",raising=False); monkeypatch.delenv("AEGISX_ENVIRONMENT",raising=False)
    assert AegisXRuntime(tmp_path,tmp_path/"absent")._selected_environment() == ""


@pytest.mark.parametrize("codes", [(0,0,0,7),(0,0,9),(0,0,0,0)])
def test_maintenance_always_cleans_only_database_it_started(tmp_path,codes):
    """Failed setup/maintenance cleans owned container through stop, never down/volumes."""
    runner=Runner(codes); provider=ComposeProvider(("fake-compose",))
    obj=AegisXRuntime(tmp_path,tmp_path/".env",runner=runner,providers=(provider,))
    result=obj.data_status()
    assert result in {0,1,7}
    assert runner.calls[-1][-2:] == ("stop","postgres")
    assert all("--volumes" not in argv for argv in runner.calls)


@pytest.mark.parametrize("codes,expected", [((7,),7),((0,8),8),((0,0),0)])
def test_local_maintenance_propagates_failure_code(tmp_path,codes,expected):
    """Local maintenance preserves setup/command exit codes for reliable automation."""
    runner=Runner(codes); obj=AegisXRuntime(tmp_path,tmp_path/".env",runner=runner,providers=())
    assert obj.local_verify() == expected


@pytest.mark.parametrize("error", [OSError("synthetic"),KeyboardInterrupt()])
def test_start_interruption_stops_owned_container(tmp_path,error):
    """Interrupted start cleans up a newly created database but propagates the interruption."""
    runner=Runner([0,error]); provider=ComposeProvider(("fake-compose",))
    obj=AegisXRuntime(tmp_path,tmp_path/".env",runner=runner,providers=(provider,))
    with pytest.raises(type(error)): obj._start_postgres((provider,))
    assert runner.calls[-1][-2:] == ("stop","postgres")


@pytest.mark.parametrize("kind", ["default","environment","env-file"])
def test_realtime_mode_precedence_is_explicit(tmp_path,monkeypatch,kind):
    """Environment overrides .env; duplicate exported entries take their last value; default is off."""
    monkeypatch.delenv("AEGISX_REALTIME_MODE",raising=False)
    manager=RealtimeManager(tmp_path)
    if kind == "environment":
        monkeypatch.setenv("AEGISX_REALTIME_MODE"," REQUIRED "); expected=("required","environment")
    elif kind == "env-file":
        (tmp_path/".env").write_text('OTHER=1\nAEGISX_REALTIME_MODE=off\nexport AEGISX_REALTIME_MODE="auto"\n')
        expected=("auto",".env")
    else: expected=("off","default")
    assert manager._configured_mode() == expected


@pytest.mark.parametrize("kind", ["symlink","directory","writable"])
def test_realtime_configuration_refuses_unsafe_env(tmp_path,kind):
    """Realtime activation cannot replace an unsafe .env or redirect writes through a symlink."""
    env=tmp_path/".env"
    if kind == "symlink": (tmp_path/"other").write_text("keep"); env.symlink_to(tmp_path/"other")
    elif kind == "directory": env.mkdir()
    else: env.write_text("keep"); env.chmod(0o666)
    with pytest.raises(InstallError): RealtimeManager(tmp_path)._set_mode("auto")


def test_realtime_env_update_preserves_other_settings_and_mode(tmp_path):
    """An atomic mode update deduplicates the selected key and preserves unrelated configuration."""
    env=tmp_path/".env"; env.write_text("OTHER=keep\nexport AEGISX_REALTIME_MODE=off\nAEGISX_REALTIME_MODE=required\n"); env.chmod(0o640)
    RealtimeManager(tmp_path)._set_mode("auto")
    assert env.read_text() == "OTHER=keep\nAEGISX_REALTIME_MODE=auto\n"
    assert env.stat().st_mode & 0o777 == 0o640


def test_service_controls_and_unavailable_runner_are_rejected(tmp_path):
    """Control characters never enter systemd paths; absent command becomes ServiceError."""
    with pytest.raises(ServiceError): _quote("unsafe\npath")
    manager=ServiceManager(tmp_path,home=tmp_path/"home",runner=Runner([OSError("missing")]))
    with pytest.raises(ServiceError): manager._call(("systemctl","--user","status"))


@pytest.mark.parametrize("code,expected", [(0,True),(1,False)])
def test_doctor_reports_available_provider(tmp_path,code,expected):
    """Doctor success requires available uv and a provider; no host mutation occurs."""
    obj=AegisXRuntime(tmp_path,tmp_path/".env",runner=Runner(missing={"uv"} if code else ()),providers=(ComposeProvider(("fake",)),))
    assert (obj.doctor() == 0) is expected


@pytest.mark.parametrize("scenario", ["valid","wrong-hash","writable","hardlink","oversized","missing"])
def test_vendor_override_trust_is_exact_and_bounded(tmp_path,monkeypatch,scenario):
    """Vendor override requires trusted metadata, exact digest and bounded size; root ownership is simulated only."""
    path=tmp_path/"vendor.conf";payload=b"trusted test configuration"
    if scenario != "missing":path.write_bytes(b"x"*32769 if scenario == "oversized" else payload)
    if scenario == "writable":path.chmod(0o666)
    if scenario == "hardlink":(tmp_path/"alias").hardlink_to(path)
    original_lstat=Path.lstat;original_fstat=os.fstat
    def as_root(info):
        values=list(info);values[4]=0
        if stat.S_ISDIR(info.st_mode):values[0] &= ~0o022
        return os.stat_result(values)
    with monkeypatch.context() as patch:
        patch.setattr(service,"_VENDOR_OVERRIDE",path)
        patch.setattr(service,"_VENDOR_SHA256","0"*64 if scenario == "wrong-hash" else hashlib.sha256(payload).hexdigest())
        patch.setattr(Path,"lstat",lambda self,*a,**kw:as_root(original_lstat(self,*a,**kw)))
        patch.setattr(service.os,"fstat",lambda fd:as_root(original_fstat(fd)))
        result=ServiceManager._vendor_compatible(str(path))
    assert result is (scenario == "valid")
