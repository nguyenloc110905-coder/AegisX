"""Additional component contracts; temporary storage only, never native VM proof."""
from dataclasses import replace
from datetime import UTC,datetime,timedelta
from types import SimpleNamespace
from uuid import UUID
import json,sqlite3,struct
import pytest
from aegisx_agent.realtime.reconciliation import PollingProcess,ProcessSnapshot,PollingReconciler,RealtimeSnapshotReconciler
from aegisx_agent.realtime.types import ProcessIdentity,KernelLifecycleRecord,KernelEventKind
from aegisx_agent.realtime.coordinator import ProcessTelemetryCoordinator,RealtimeMode,RestartBackoff
from aegisx_agent.realtime.normalization import ClockAnchor
from aegisx_agent.realtime import install_state
from aegisx_agent.coverage import CoverageReporter,_component
from aegisx_agent.local_store import LocalTelemetryStore,LocalStoreIntegrityError,LocalStorePathError
from aegisx_agent.local_types import CoverageGapCategory,RecoveryMode
from aegisx_agent.events import NormalizedEvent

NOW=datetime(2026,12,23,tzinfo=UTC)
IDENTITY=ProcessIdentity(UUID(int=1),42,100)

@pytest.mark.parametrize('change',[{'pid':0},{'create_time':-1},{'ppid':-1},{'name':''}])
def test_polling_identity_rejects_invalid_fields(change):
 data=dict(pid=42,create_time=100.,ppid=1,name='fixture',executable=None,user=None,command_line=())
 data.update(change)
 with pytest.raises(ValueError):PollingProcess(**data)

@pytest.mark.parametrize('change',[{'clock_ticks':0},{'clock_ticks':-1},{'polling_boot_time':float('nan')},{'polling_boot_time':float('inf')},{'polling_boot_time':-1.}])
def test_snapshot_rejects_invalid_clock_domains(change):
 with pytest.raises(ValueError):ProcessSnapshot((),True,**change)

def test_duplicate_snapshot_identity_cannot_be_used_as_baseline():
 p=PollingProcess(42,100.,1,'fixture',None,None,())
 with pytest.raises(ValueError):ProcessSnapshot((p,p),True)

@pytest.mark.parametrize('cls',[PollingReconciler,RealtimeSnapshotReconciler])
def test_incomplete_snapshot_cannot_establish_baseline(cls):
 with pytest.raises(ValueError):cls().establish_baseline(ProcessSnapshot((),False))

@pytest.mark.parametrize('limit',[0,-1])
def test_polling_limit_must_be_positive(limit):
 with pytest.raises(ValueError):PollingReconciler(limit)

@pytest.mark.parametrize('change',[{'tgid':0},{'process_start_boottime_ns':-1}])
def test_kernel_identity_rejects_invalid_values(change):
 with pytest.raises(ValueError):replace(IDENTITY,**change)

@pytest.mark.parametrize('change',[{'pid':0},{'pid':43},{'parent_tgid':-1},{'uid':-1},{'event_boottime_ns':99},{'comm':''},{'comm':'x'*257},{'executable':'x'*4097},{'kind':KernelEventKind.EXEC},{'signal':-1}])
def test_kernel_records_reject_invalid_identity_and_boundaries(change):
 data=dict(kind=KernelEventKind.FORK,identity=IDENTITY,event_boottime_ns=101,pid=42,parent_tgid=1,uid=1000,comm='fixture')
 data.update(change)
 with pytest.raises(ValueError):KernelLifecycleRecord(**data)

@pytest.mark.parametrize('change',[{'external_device_id':''},{'heartbeat_seconds':0},{'heartbeat_seconds':-1},{'reconciliation_heartbeats':0},{'shutdown_timeout_seconds':0}])
def test_coordinator_rejects_invalid_configuration_before_launch(change):
 async def should_not_run():raise AssertionError('must not start a helper')
 data=dict(mode=RealtimeMode.AUTO,source_factory=should_not_run,store=object(),snapshot_provider=should_not_run,external_device_id='fixture',clock_anchor=ClockAnchor(0,NOW))
 data.update(change)
 with pytest.raises(ValueError):ProcessTelemetryCoordinator(**data)

@pytest.mark.parametrize('initial,maximum',[(0,1),(-1,1),(3,2)])
def test_retry_budget_rejects_invalid_bounds(initial,maximum):
 with pytest.raises(ValueError):RestartBackoff(initial,maximum)

def test_receipt_loader_rejects_missing_and_malformed_files(tmp_path):
 path=tmp_path/'receipt.json'
 assert install_state.load_credential_consent_receipt(path) is None
 for data in ['{','[]','null','{"version":1}']:
  path.write_text(data);assert install_state.load_credential_consent_receipt(path) is None
 with pytest.raises(ValueError):install_state._open_root_controlled(type(path)('relative'))

@pytest.mark.parametrize('raw,expected',[(b'',False),(b'0'*19,False),(struct.pack('<IIIII',0x02000001,0,0,0xC0,0),True),(struct.pack('<IIIII',0x02000001,0,0,0xC0,0)+b'\0'*4,False),(struct.pack('<IIIIII',0x03000001,0,0,0xC0,0,0),True),(struct.pack('<IIIIII',0x03000001,0,0,0xC0,0,1),False),(struct.pack('<IIIII',0x01000001,0,0,0xC0,0),False)])
def test_capability_encoding_requires_exact_revision_and_root_id(raw,expected):
 assert install_state._exact_credential_capabilities(raw) is expected

@pytest.mark.parametrize('kind',['directory','symlink'])
def test_auto_mode_refuses_non_regular_helper(tmp_path,kind):
 helper=tmp_path/'helper'
 if kind=='directory':helper.mkdir()
 else:helper.symlink_to(tmp_path/'missing')
 receipt=SimpleNamespace(helper_path=helper,helper_sha256='0'*64)
 settings=SimpleNamespace(realtime_mode=RealtimeMode.AUTO,ebpf_helper_path=helper)
 assert install_state.resolve_realtime_mode(settings,receipt) is RealtimeMode.OFF

@pytest.mark.parametrize('category,component',[(CoverageGapCategory.CREDENTIAL_RECORD_LOSS,'realtime_credentials'),(CoverageGapCategory.HELPER_DISCONNECTED,'realtime_process'),(CoverageGapCategory.CLOCK_REGRESSION,'clock'),(CoverageGapCategory.STORAGE_LIMIT,'local_store')])
def test_gap_component_preserves_origin(category,component):assert _component(category)==component

def test_gap_reporter_requires_device_identity():
 with pytest.raises(ValueError):CoverageReporter('')

def sample():return NormalizedEvent(id=str(UUID(int=7)),timestamp=NOW,event_type='system.status',source='closure_fixture',severity_hint='normal',data={'value':1},metadata={})

@pytest.mark.parametrize('first,second,expected',[(2,3,5),(None,3,None),(2,None,None)])
def test_persistent_gap_sidecar_combines_counts_without_losing_unknown(tmp_path,first,second,expected):
 store=LocalTelemetryStore(tmp_path/'state/journal.sqlite3',20,100000,clock=lambda:NOW)
 try:
  store._write_gap_sidecar(CoverageGapCategory.STORAGE_LIMIT,NOW,first)
  store._write_gap_sidecar(CoverageGapCategory.STORAGE_LIMIT,NOW+timedelta(seconds=1),second)
  payload=json.loads(store._gap_sidecar.read_text())
  assert payload['dropped_event_count']==expected and payload['started_at']==NOW.isoformat()
 finally:store.close()

@pytest.mark.parametrize('kind',['bad-json','missing-count','negative-count','directory','symlink','oversize'])
def test_existing_sidecar_is_never_silently_overwritten_when_invalid(tmp_path,kind):
 store=LocalTelemetryStore(tmp_path/'state/journal.sqlite3',20,100000,clock=lambda:NOW)
 path=store._gap_sidecar
 if kind=='directory':path.mkdir()
 elif kind=='symlink':path.symlink_to(tmp_path/'missing')
 elif kind=='oversize':path.write_text('x'*4097)
 elif kind=='bad-json':path.write_text('{')
 else:
  payload={'category':'STORAGE_LIMIT','started_at':NOW.isoformat(),'dropped_event_count':-1}
  if kind=='missing-count':del payload['dropped_event_count']
  path.write_text(json.dumps(payload))
 try:
  with pytest.raises((LocalStoreIntegrityError,LocalStorePathError)):store._write_gap_sidecar(CoverageGapCategory.STORAGE_LIMIT,NOW,1)
  assert path.exists() or path.is_symlink()
 finally:store.close()

@pytest.mark.parametrize('field,value,reason',[('event_id',str(UUID(int=9)),'event_id_mismatch'),('payload_hash','0'*64,'payload_hash_mismatch'),('payload_bytes',1,'payload_size_mismatch')])
def test_journal_verification_detects_changed_record_metadata(tmp_path,field,value,reason):
 path=tmp_path/'state/journal.sqlite3';store=LocalTelemetryStore(path,20,100000,clock=lambda:NOW)
 try:
  store.enqueue([sample()])
  with sqlite3.connect(path) as c:c.execute('UPDATE local_events SET '+field+'=?',(value,))
  result=store.verify();assert not result.valid and result.failure_category==reason
 finally:store.close()
