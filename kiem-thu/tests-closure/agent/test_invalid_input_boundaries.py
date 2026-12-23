"""Boundary and corrupted local-state contracts, with harmless temporary files."""
from datetime import UTC,datetime
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID
import json,os,socket
import pytest
from aegisx_agent.realtime.normalization import ClockAnchor,assess_clock,kernel_event_uuid
from aegisx_agent.realtime.types import KernelEventKind,KernelLifecycleRecord,ProcessIdentity
from aegisx_agent.realtime import protocol
from aegisx_agent.command_line_observations import CommandLineObservationTracker
from aegisx_agent.collectors.network import NetworkCollector
from aegisx_agent.local_store import LocalTelemetryStore,LocalStorePathError

NOW=datetime(2026,12,23,tzinfo=UTC)
@pytest.mark.parametrize('kind',['anchor-negative','anchor-naive','observation-negative','observation-naive','device-empty'])
def test_invalid_clock_or_device_cannot_create_normalized_identity(kind):
    with pytest.raises(ValueError):
        if kind=='anchor-negative':ClockAnchor(-1,NOW)
        elif kind=='anchor-naive':ClockAnchor(0,NOW.replace(tzinfo=None))
        elif kind=='observation-negative':assess_clock(ClockAnchor(0,NOW),observed_boottime_ns=-1,observed_utc=NOW)
        elif kind=='observation-naive':assess_clock(ClockAnchor(0,NOW),observed_boottime_ns=0,observed_utc=NOW.replace(tzinfo=None))
        else:
            record=KernelLifecycleRecord(kind=KernelEventKind.FORK,identity=ProcessIdentity(UUID(int=1),42,100),event_boottime_ns=101,pid=42,parent_tgid=1,uid=1000,comm='fixture')
            kernel_event_uuid('',record)

@pytest.mark.parametrize('settings',[{'max_entries':0},{'max_entries':4097},{'max_events':0}])
def test_command_cache_limits_are_bounded(settings):
    with pytest.raises(ValueError):CommandLineObservationTracker(**settings)

@pytest.mark.parametrize('payload',[
    {'version':2,'fingerprints':[]},
    {'version':1,'fingerprints':[[1,'start','a'*64],[2,'start','b'*64]]},
    {'version':1,'fingerprints':[[0,'start','a'*64]]},
    {'version':1,'fingerprints':[['1','start','a'*64]]},
    {'version':1,'fingerprints':[[1,5,'a'*64]]},
    {'version':1,'fingerprints':[[1,'start',3]]},
    {'version':1,'fingerprints':[[1,'start','short']]},
])
def test_corrupt_acknowledgement_cache_does_not_suppress_observation(tmp_path,payload):
    path=tmp_path/'cache.json';path.write_text(json.dumps(payload))
    tracker=CommandLineObservationTracker(max_entries=1,state_path=path)
    assert not tracker._delivered

@pytest.mark.parametrize('address',[(),('127.0.0.1',-1),('127.0.0.1',65536)])
def test_network_address_rejects_missing_or_out_of_range_port(address):
    with pytest.raises(ValueError):NetworkCollector._address(address)

@pytest.mark.parametrize('pid',[0,-1])
def test_network_socket_pid_cannot_be_non_positive(pid):
    target=NetworkCollector()
    with pytest.raises(ValueError):target._record(SimpleNamespace(laddr=('127.0.0.1',1),raddr=(),type=socket.SOCK_STREAM,status='LISTEN',pid=pid))

@pytest.mark.parametrize('kind',['symlink','directory','foreign-owner'])
def test_sqlite_path_rejects_non_regular_or_foreign_artifact(tmp_path,monkeypatch,kind):
    directory=tmp_path/'journal';directory.mkdir();path=directory/'local.sqlite'
    if kind=='symlink':path.symlink_to(directory/'missing')
    elif kind=='directory':path.mkdir()
    else:
        path.write_bytes(b'fixture');original=Path.lstat
        def lstat(p,*a,**k):
            result=original(p,*a,**k)
            if p==path:
                fields=list(result);fields[4]=os.getuid()+1;return os.stat_result(fields)
            return result
        monkeypatch.setattr(Path,'lstat',lstat)
    with pytest.raises(LocalStorePathError):LocalTelemetryStore._prepare_path(path)

@pytest.mark.parametrize('payload',[{'invalid':object()},{'text':'x'*17000}])
def test_wire_encoder_rejects_non_json_or_oversize_payload(payload):
    with pytest.raises(protocol.HelperProtocolError):protocol.encode_message(protocol.HelperMessageType.HELLO,payload)

@pytest.mark.parametrize('kind',['mapping','ack-missing','shutdown-sequence','wrong-control'])
def test_control_frames_require_correct_shape_and_sequence(kind):
    with pytest.raises(protocol.HelperProtocolError):
        if kind=='mapping':protocol.encode_message(protocol.HelperMessageType.HELLO,[])
        elif kind=='ack-missing':protocol.encode_control_message(protocol.HelperMessageType.ACK,session_id=UUID(int=1))
        elif kind=='shutdown-sequence':protocol.encode_control_message(protocol.HelperMessageType.SHUTDOWN_REQUEST,session_id=UUID(int=1),sequence=1)
        else:protocol.encode_control_message(protocol.HelperMessageType.HELLO,session_id=UUID(int=1))

@pytest.mark.parametrize('kind',['legacy-credential','incoming-control','nonobject-json'])
def test_decoder_rejects_direction_or_legacy_message_mismatch(kind):
    message=protocol.HelperMessageType.CREDENTIAL_CHANGE if kind=='legacy-credential' else protocol.HelperMessageType.ACK if kind=='incoming-control' else protocol.HelperMessageType.HELLO
    raw=b'[]' if kind=='nonobject-json' else b'{}'
    packet=protocol.HEADER.pack(protocol.PROTOCOL_MAGIC,1,int(message),len(raw))+raw
    with pytest.raises(protocol.HelperProtocolError):protocol.decode_packet(packet)
