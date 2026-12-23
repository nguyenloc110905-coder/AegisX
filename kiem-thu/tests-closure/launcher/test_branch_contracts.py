"""Launcher precondition/error contracts; no sudo, capabilities or native helper."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import json,os,subprocess
import pytest
from aegisx_launcher import installer as ins,state
from aegisx_launcher.installer import InstallLayout,RealtimeInstaller,InstallError
from aegisx_launcher.service import ServiceManager,ServiceError
from aegisx_launcher.commands import CommandResult

@pytest.fixture
def rig(tmp_path):
 source=tmp_path/'helper';source.write_bytes(b'never executed');source.chmod(0o755)
 proof=tmp_path/'proof';proof.write_bytes(b'never executed');proof.chmod(0o755)
 directory=tmp_path/'state';directory.mkdir(mode=0o700)
 layout=InstallLayout(source,tmp_path/'installed/helper',directory/'realtime.json',proof,directory/'provenance.json')
 return RealtimeInstaller(tmp_path,layout=layout,elevated_prefix=(),runner=SimpleNamespace(executable_exists=lambda _:True)),layout

@pytest.mark.parametrize('kind',['relative-source','source-symlink','source-directory','writable-source','relative-proof','proof-symlink','proof-directory','writable-proof','proof-not-executable','target-symlink','staging-symlink','backup-symlink','relative-target'])
def test_install_preconditions_reject_unsafe_artifacts_before_commands(rig,tmp_path,kind):
 target,layout=rig
 if kind=='relative-source':layout=replace(layout,source=Path('helper'))
 elif kind=='source-symlink':layout.source.unlink();layout.source.symlink_to(tmp_path/'missing')
 elif kind=='source-directory':layout.source.unlink();layout.source.mkdir()
 elif kind=='writable-source':layout.source.chmod(0o777)
 elif kind=='relative-proof':layout=replace(layout,proof=Path('proof'))
 elif kind=='proof-symlink':layout.proof.unlink();layout.proof.symlink_to(tmp_path/'missing')
 elif kind=='proof-directory':layout.proof.unlink();layout.proof.mkdir()
 elif kind=='writable-proof':layout.proof.chmod(0o777)
 elif kind=='proof-not-executable':layout.proof.chmod(0o600)
 elif kind=='relative-target':layout=replace(layout,target=Path('target'))
 else:
  path={'target-symlink':layout.target,'staging-symlink':layout.staging,'backup-symlink':layout.backup}[kind]
  path.parent.mkdir(exist_ok=True);path.symlink_to(tmp_path/'missing')
 target.layout=layout
 with pytest.raises(InstallError):target._validate_source()

@pytest.mark.parametrize('missing',['rm','setcap','getcap','install','mkdir','mv','sha256sum','sudo'])
def test_missing_install_tools_fail_closed(rig,missing):
 target,_=rig;target._elevated_prefix=('sudo','--')
 target._runner=SimpleNamespace(executable_exists=lambda n:n!=missing)
 with pytest.raises(InstallError):target._validate_tools()

@pytest.mark.parametrize('raw,expected',[('',''),('file caps',''),('file cap_bpf=p',''),('file cap_bpf,cap_perfmon=ep','cap_bpf,cap_perfmon')])
def test_capability_parser_rejects_absent_or_non_effective_flags(raw,expected):assert ins._parse_capabilities(raw)==frozenset(expected.split(',') if expected else [])

def test_duplicate_consent_keys_are_ambiguous():
 with pytest.raises(ValueError):ins._unique_provenance_fields([('version',1),('version',1)])

@pytest.mark.parametrize('pid,mode,expected',[(0,'unused',False),(-1,'unused',False),(123,'missing',False),(123,'denied',True),(123,'alive',True)])
def test_pid_liveness_handles_missing_and_permission_denied(monkeypatch,pid,mode,expected):
 calls=[]
 def kill(p,s):
  calls.append((p,s))
  if mode=='missing':raise ProcessLookupError
  if mode=='denied':raise PermissionError
 monkeypatch.setattr(state.os,'kill',kill)
 assert state._pid_is_alive(pid) is expected
 assert calls==([] if pid<=0 else [(pid,0)])

@pytest.mark.parametrize('kind',['custom','xdg','default'])
def test_state_directory_precedence_is_explicit(tmp_path,monkeypatch,kind):
 monkeypatch.delenv('AEGISX_AGENT_STATE_DIR',raising=False);monkeypatch.delenv('XDG_STATE_HOME',raising=False)
 monkeypatch.setattr(state.Path,'home',lambda:tmp_path)
 if kind=='custom':monkeypatch.setenv('AEGISX_AGENT_STATE_DIR',str(tmp_path/'custom'));expected=tmp_path/'custom/launcher.json'
 elif kind=='xdg':monkeypatch.setenv('XDG_STATE_HOME',str(tmp_path/'xdg'));expected=tmp_path/'xdg/aegisx/launcher.json'
 else:expected=tmp_path/'.local/state/aegisx/launcher.json'
 assert state.LauncherState.default().path==expected

def test_atomic_write_failure_releases_lock_and_removes_temporary_file(tmp_path,monkeypatch):
 target=state.LauncherState(tmp_path/'state/launcher.json')
 def fail(*a):raise OSError('simulated disk sync failure')
 monkeypatch.setattr(state.os,'fsync',fail)
 with pytest.raises(OSError):target.acquire()
 assert target._lock_fd is None
 assert list(target.path.parent.glob('.launcher-*.tmp'))==[]

def test_service_rejects_trailing_space_before_render(tmp_path):
 manager=ServiceManager(tmp_path/'trailing ',home=tmp_path)
 with pytest.raises(ServiceError):manager.render()
