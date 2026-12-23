"""Portable failure contracts; all commands and service management are stubbed."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
import os
import pytest
from aegisx_launcher import service
from aegisx_launcher.service import ServiceManager,ServiceError
from aegisx_launcher.runtime import AegisXRuntime
from aegisx_launcher.installer import RealtimeInstaller,InstallLayout,InstallError
from aegisx_launcher.commands import CommandResult

@pytest.mark.parametrize('prepared,uv,providers',[(True,True,('unused',)),(False,False,('unused',)),(False,True,())])
def test_runtime_missing_prerequisites_never_starts_process(tmp_path,prepared,uv,providers):
    spawn=Mock(side_effect=AssertionError('must not spawn'))
    runtime=AegisXRuntime(tmp_path,tmp_path/'env',runner=SimpleNamespace(executable_exists=lambda _:uv),providers=providers,process_factory=spawn)
    assert runtime.run(prepared=prepared)==1
    spawn.assert_not_called()

def test_runtime_does_not_continue_when_postgres_start_fails(tmp_path,monkeypatch):
    runtime=AegisXRuntime(tmp_path,tmp_path/'env',runner=SimpleNamespace(executable_exists=lambda _:True),providers=('unused',))
    monkeypatch.setattr(runtime,'_start_postgres',lambda _: (None,False))
    assert runtime.run()==1
    assert runtime.local_prune(apply=True,confirmed=False)==2
    assert runtime.data_status()==1

def test_maintenance_prints_output_and_preserves_command_exit_code(tmp_path,monkeypatch,capsys):
    runner=SimpleNamespace(executable_exists=lambda _:True,run=Mock(return_value=CommandResult(('fixture',),7,'partial report','disk failure')))
    runtime=AegisXRuntime(tmp_path,tmp_path/'env',runner=runner,providers=('unused',))
    monkeypatch.setattr(runtime,'_start_postgres',lambda _: ('unused',False))
    monkeypatch.setattr(runtime,'_prepare_api',lambda:True)
    assert runtime.data_status()==7
    assert 'partial report' in capsys.readouterr().out
    assert runner.run.call_count==1

def test_service_properties_require_active_state(tmp_path):
    manager=ServiceManager(tmp_path,home=tmp_path,runner=SimpleNamespace(run=lambda *a,**k:CommandResult(('fixture',),0,'UnitFileState=enabled','')))
    with pytest.raises(ServiceError,match='cannot inspect'):manager._properties()

def test_service_file_rejects_directory_without_reading_it(tmp_path):
    manager=ServiceManager(tmp_path,home=tmp_path);manager.unit_path.mkdir(parents=True)
    with pytest.raises(ServiceError,match='non-regular'):manager._read_unit()

def test_vendor_override_rejects_untrusted_parent_metadata(tmp_path,monkeypatch):
    path=tmp_path/'override.conf';path.write_text('fixture')
    monkeypatch.setattr(service,'_VENDOR_OVERRIDE',path)
    # The ordinary user's temporary directory is not a root-controlled vendor directory.
    assert ServiceManager._vendor_compatible(str(path)) is False

@pytest.mark.parametrize('failure',['write','fsync','replace'])
def test_receipt_restore_failure_preserves_previous_bytes_and_cleans_temp(tmp_path,monkeypatch,failure):
    receipt=tmp_path/'receipt';receipt.write_bytes(b'previous')
    layout=InstallLayout(tmp_path/'source',tmp_path/'target',receipt,tmp_path/'proof',tmp_path/'provenance')
    target=RealtimeInstaller(tmp_path,layout=layout,elevated_prefix=())
    def fail(*a):raise OSError('injected I/O failure')
    monkeypatch.setattr(os,failure,fail)
    with pytest.raises(OSError):target._restore_receipt(b'new',0o600)
    assert receipt.read_bytes()==b'previous'
    assert list(tmp_path.glob('.realtime-consent-restore-*'))==[]

@pytest.mark.parametrize('artifact',['symlink','directory','wrong-owner'])
def test_disable_rejects_unsafe_artifacts_before_commands(tmp_path,monkeypatch,artifact):
    path=tmp_path/'helper'
    if artifact=='symlink':path.symlink_to(tmp_path/'missing')
    elif artifact=='directory':path.mkdir()
    else:path.write_bytes(b'fixture')
    layout=InstallLayout(tmp_path/'source',path,tmp_path/'receipt',tmp_path/'proof',tmp_path/'provenance')
    runner=SimpleNamespace(run=Mock(side_effect=AssertionError('must not execute')))
    target=RealtimeInstaller(tmp_path,layout=layout,elevated_prefix=(),runner=runner)
    if artifact=='wrong-owner':
        original=Path.lstat
        def lstat(p,*a,**k):
            result=original(p,*a,**k)
            if p==path:
                fields=list(result);fields[4]=os.getuid()+1;return os.stat_result(fields)
            return result
        monkeypatch.setattr(Path,'lstat',lstat)
    with pytest.raises(InstallError):target.disable()
    runner.run.assert_not_called()

def test_disable_missing_install_removes_stale_consent_only(tmp_path):
    receipt=tmp_path/'receipt';receipt.write_text('stale')
    layout=InstallLayout(tmp_path/'source',tmp_path/'missing',receipt,tmp_path/'proof',tmp_path/'provenance')
    target=RealtimeInstaller(tmp_path,layout=layout,elevated_prefix=())
    target.disable()
    assert not receipt.exists()
    target._stop_running_helpers(layout.target)
