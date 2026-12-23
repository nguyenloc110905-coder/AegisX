"""Trust decisions under scoped metadata simulation, without granting capabilities."""
from datetime import UTC,datetime
from pathlib import Path
from types import SimpleNamespace
import hashlib,os,stat,struct
import pytest
from aegisx_agent.realtime import install_state as ins
from aegisx_agent.realtime.coordinator import RealtimeMode
from aegisx_agent.local_types import CoverageGap,CoverageGapCategory,RecoveryMode,LocalVerifyResult,LocalEventTypeStats

@pytest.mark.parametrize('fault',['none','parent-owner','parent-mode','parent-type','file-owner','file-mode','file-type','capability','hash','missing-xattr'])
def test_credential_authorization_requires_complete_trust_chain(tmp_path,monkeypatch,fault):
    helper=tmp_path/'helper';helper.write_bytes(b'component fixture');helper.chmod(0o755)
    settings=SimpleNamespace(credential_telemetry=True,realtime_mode=RealtimeMode.AUTO,ebpf_helper_path=helper)
    receipt=ins.CredentialConsentReceipt(version=1,consented_at=datetime(2026,12,23,tzinfo=UTC),helper_path=helper,
        helper_sha256='0'*64 if fault=='hash' else hashlib.sha256(helper.read_bytes()).hexdigest(),feature='credential_changes')
    original_lstat=Path.lstat;original_fstat=os.fstat
    def parent_stat(path,*a,**k):
        if path in helper.parents:
            return SimpleNamespace(st_mode=stat.S_IFDIR | (0o777 if fault=='parent-mode' else 0o755) if fault!='parent-type' else stat.S_IFREG|0o644,
                st_uid=1000 if fault=='parent-owner' else 0)
        return original_lstat(path,*a,**k)
    def file_stat(fd):
        current=original_fstat(fd)
        return SimpleNamespace(st_mode=(stat.S_IFDIR if fault=='file-type' else stat.S_IFREG)|(0o777 if fault=='file-mode' else 0o755),
            st_uid=1000 if fault=='file-owner' else 0)
    def capability(*a):
        if fault=='missing-xattr':raise OSError('capability absent')
        return b'invalid' if fault=='capability' else struct.pack('<IIIII',0x02000001,0,0,0xC0,0)
    monkeypatch.setattr(Path,'lstat',parent_stat);monkeypatch.setattr(os,'fstat',file_stat);monkeypatch.setattr(os,'getxattr',capability)
    assert ins.resolve_credential_capture(settings,receipt) is (fault=='none')

@pytest.mark.parametrize('fault',['owner','mode','type'])
def test_root_artifact_descriptor_is_closed_on_unsafe_metadata(tmp_path,monkeypatch,fault):
    path=tmp_path/'artifact';path.write_bytes(b'fixture');original=Path.lstat
    monkeypatch.setattr(Path,'lstat',lambda p,*a,**k:SimpleNamespace(st_mode=stat.S_IFDIR|0o755,st_uid=0) if p in path.parents else original(p,*a,**k))
    monkeypatch.setattr(os,'fstat',lambda fd:SimpleNamespace(st_mode=(stat.S_IFDIR if fault=='type' else stat.S_IFREG)|(0o777 if fault=='mode' else 0o644),st_uid=1000 if fault=='owner' else 0))
    original_close=os.close;closed=[]
    def close(fd):closed.append(fd);original_close(fd)
    monkeypatch.setattr(os,'close',close)
    with pytest.raises(ValueError,match='owner/mode'):ins._open_root_controlled(path)
    assert len(closed)==1

@pytest.mark.parametrize('change',[{'id':0},{'started_at':datetime(2026,12,23)},{'ended_at':datetime(2026,12,22,tzinfo=UTC)},{'dropped_event_count':-1},{'reported_at':datetime(2026,12,23)}])
def test_gap_metadata_rejects_invalid_range_or_naive_time(change):
    data=dict(id=1,started_at=datetime(2026,12,23,tzinfo=UTC),ended_at=datetime(2026,12,23,tzinfo=UTC),
        category=CoverageGapCategory.STORAGE_LIMIT,reason='fixture',dropped_event_count=None,recovery_mode=RecoveryMode.UNAVAILABLE,reported_event_id=None,reported_at=None)
    data.update(change)
    with pytest.raises(ValueError):CoverageGap(**data)

def test_negative_local_counts_are_rejected():
    with pytest.raises(ValueError):LocalVerifyResult(True,-1,None,None)
    with pytest.raises(ValueError):LocalEventTypeStats('fixture',-1,0,datetime.now(UTC),datetime.now(UTC))
