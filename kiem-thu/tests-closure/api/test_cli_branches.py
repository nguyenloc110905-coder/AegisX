"""CLI rendering/routing/error contracts; no external service or process action."""
import argparse,asyncio,io,json
from pathlib import Path
from types import SimpleNamespace as NS
from datetime import UTC,datetime
from uuid import UUID
import pytest
from aegisx_api.operator import cli,live

@pytest.mark.parametrize('document,needle',[
 ({'kind':'unrecognized','value':'fixture'},'fixture'),
 ({'kind':'events','rows':[],'offset':0,'has_more':False},'No matching stored evidence'),
 ({'kind':'events','rows':[{'name':'safe\x1b[31m','optional':None}],'offset':0,'has_more':False},'\\u001b'),
 ({'kind':'fd-summary','since':'start','until':'end','examined_detections':0,'scan_limit':10,'scan_truncated':False,'groups':[],'distinct_group_count':0,'groups_truncated':False,'warning':'fixture warning'},'No matching stored FD'),
])
def test_fallback_rendering_is_bounded_and_escapes_control_characters(monkeypatch,capsys,document,needle):
 monkeypatch.setattr(cli,'render_operator_document',lambda d:None)
 cli._emit(document,as_json=False)
 text=capsys.readouterr().out;assert needle in text and '\x1b' not in text

def test_fd_group_fallback_prints_evidence_references_without_control_characters(monkeypatch,capsys):
 group={k:'fixture' for k in ['device_id','severity','score_contribution','uid_context','fd_path_kind','match_count','process_incarnations','unknown_process_identity_count','first_match_at','last_match_at','sample_detection_id','sample_event_id']}
 doc={'kind':'fd-summary','since':'start','until':'end','examined_detections':1,'scan_limit':10,'scan_truncated':False,'groups':[group],'distinct_group_count':1,'groups_truncated':False,'warning':'fixture warning'}
 monkeypatch.setattr(cli,'render_operator_document',lambda d:None)
 cli._emit(doc,as_json=False);out=capsys.readouterr().out
 assert 'aegisx show detection fixture' in out and 'aegisx show event fixture' in out

@pytest.mark.asyncio
@pytest.mark.parametrize('command,item,count',[('events',None,1),('fd-summary',None,1),('show',None,1),('show',{'id':'fixture'},1),('status',None,1),('watch',None,2),('watch',None,None)])
async def test_query_dispatch_disposes_engine_on_success_and_interruption(monkeypatch,tmp_path,command,item,count):
 calls=[];emitted=[]
 class Engine:
  async def dispose(self):calls.append('dispose')
 class Queries:
  def __init__(self,*a,**kw):pass
  async def list_rows(self,kind,filters):calls.append('list');return {'rows':[],'offset':0,'has_more':False}
  async def fd_summary(self,**kw):calls.append('fd');return {'groups':[]}
  async def show(self,*a):calls.append('show');return item
 async def status(*a):calls.append('status');return {'database':'reachable'}
 async def sleep(delay):
  calls.append('sleep')
  if count is None:raise KeyboardInterrupt
 monkeypatch.setattr(cli,'Settings',lambda **kw:NS(database_url='sqlite+aiosqlite://',device_stale_after_seconds=30))
 monkeypatch.setattr(cli,'LocalAgentSettings',lambda **kw:NS(state_directory=tmp_path))
 monkeypatch.setattr(cli,'create_async_engine',lambda *a,**kw:Engine())
 monkeypatch.setattr(cli,'async_sessionmaker',lambda *a,**kw:object())
 monkeypatch.setattr(cli,'OperatorQueries',Queries);monkeypatch.setattr(cli,'_status',status)
 monkeypatch.setattr(cli,'_emit',lambda d,**kw:emitted.append(d))
 monkeypatch.setattr(cli.asyncio,'sleep',sleep)
 args=NS(command=command,env_file=tmp_path/'absent',filters=object(),since=None,until=None,device=None,limit=2,scan_limit=10,kind='event',id=UUID(int=1),json=True,interval=.1,count=count)
 if command=='watch' and count is None:
  with pytest.raises(KeyboardInterrupt):await cli._run(args)
 else:assert await cli._run(args)==(4 if command=='show' and item is None else 0)
 assert calls[-1]=='dispose' and emitted
 if command=='watch':assert emitted[0]['sampled'] and emitted[0]['interval_seconds']==.1
 if command=='show' and item is None:assert emitted[0]['error']=='NOT_FOUND'

@pytest.mark.parametrize('json_mode',[False,True])
@pytest.mark.parametrize('error',[OSError('sensitive connection detail'),ValueError('sensitive connection detail'),TimeoutError('sensitive connection detail')])
def test_cli_connection_errors_do_not_leak_details(monkeypatch,capsys,json_mode,error):
 async def failed(args):raise error
 monkeypatch.setattr(cli,'_run',failed)
 assert cli.main(['status']+(['--json'] if json_mode else []))==1
 out=capsys.readouterr();combined=out.out+out.err
 assert 'sensitive connection detail' not in combined
 assert ('QUERY_UNAVAILABLE' in out.out) if json_mode else ('Cannot query prepared database' in out.err)

def test_cli_ctrl_c_is_130(monkeypatch):
 async def stopped(args):raise KeyboardInterrupt
 monkeypatch.setattr(cli,'_run',stopped);assert cli.main(['status'])==130

@pytest.mark.parametrize('argv',[['events','--since','2026-12-24T00:00:00Z','--until','2026-12-23T00:00:00Z'],['fd-summary','--since','2026-12-24T00:00:00Z','--until','2026-12-23T00:00:00Z']])
def test_reversed_time_windows_are_usage_errors(argv):
 with pytest.raises(SystemExit) as error:cli.main(argv)
 assert error.value.code==2

@pytest.mark.parametrize('command',['live','scan'])
def test_non_database_commands_delegate_without_loading_database(monkeypatch,command):
 monkeypatch.setattr(cli,'run_from_arguments',lambda args:7)
 monkeypatch.setattr(cli,'run_scan_from_arguments',lambda args:8)
 args=[command,'fixture.txt'] if command=='scan' else [command,'--once']
 assert cli.main(args)==(7 if command=='live' else 8)

@pytest.mark.parametrize('success',[False,True])
def test_notify_test_reports_unavailable_and_success(monkeypatch,capsys,success):
 monkeypatch.setattr(live,'send_test',lambda:success)
 assert live.run_from_arguments(NS(notify_test=True))==(0 if success else 1)
 assert ('sent a test notification' if success else 'not available') in capsys.readouterr().out

@pytest.mark.parametrize('kind',['missing','no-btime','btime'])
def test_boot_time_fallback_is_explicit(monkeypatch,kind):
 def opener(*a,**kw):
  if kind=='missing':raise FileNotFoundError
  return io.StringIO('btime 123\n' if kind=='btime' else 'cpu 0 0\n')
 monkeypatch.setattr('builtins.open',opener);monkeypatch.setattr(live.time,'time',lambda:456.)
 assert live._boot_epoch()==(123. if kind=='btime' else 456.)

@pytest.mark.parametrize('desktop,accepted',[(False,False),(True,True)])
def test_demo_observations_notify_only_on_detection(monkeypatch,capsys,desktop,accepted):
 hit=NS(severity='high',score_contribution=80,rule_id='FIXTURE_RULE')
 matched=NS(process_id=42,data={'ppid':1});clean=NS(process_id=43,data={})
 class Engine:
  def evaluate(self,event):return [hit] if event is matched else []
 monkeypatch.setattr(live,'create_default_engine',Engine)
 monkeypatch.setattr(live,'_demo_events',lambda:iter([('matched fixture',matched,False),('clean fixture',clean,True)]))
 monkeypatch.setattr(live,'_feed_correlator',lambda *a:None)
 sleeps=[];monkeypatch.setattr(live.time,'sleep',lambda v:sleeps.append(v))
 notifier=NS(desktop_available=desktop,threshold=80,notify=lambda *a:accepted,summary=lambda:'fixture summary')
 assert live.run_live(interval=.1,show_clean=True,once=False,demo=True,notifier=notifier)==0
 out=capsys.readouterr().out;assert 'FIXTURE_RULE' in out and 'clean fixture' in out and 'fixture summary' in out
 assert sleeps==([.35] if accepted else [])

@pytest.mark.parametrize('outcome,thawed',[('frozen',1),('would-freeze',0),('ignored',0)])
def test_watch_routes_response_and_thaws_only_owned_fixture(monkeypatch,capsys,outcome,thawed):
 hit=NS(severity='high',score_contribution=80,rule_id='FIXTURE_RULE')
 class Proc:
  def __init__(self,pid,detected):self.pid=pid;self.detected=detected;self.argv=['fixture'];self.ppid=1
  def key(self):return (self.pid,1)
  def event(self):return self
 class Engine:
  def evaluate(self,event):return [hit] if event.detected else []
 baseline=Proc(1,False);detected=Proc(2,True);clean=Proc(3,False)
 scans=iter([[baseline],[baseline,detected,clean]])
 monkeypatch.setattr(live,'_scan',lambda *a:next(scans));monkeypatch.setattr(live,'_boot_epoch',lambda:0.)
 monkeypatch.setattr(live,'create_default_engine',Engine);monkeypatch.setattr(live,'_feed_correlator',lambda *a:None)
 sleeps=[]
 def sleep(value):
  sleeps.append(value)
  if len(sleeps)>1:raise KeyboardInterrupt
 monkeypatch.setattr(live.time,'sleep',sleep)
 actions=[]
 responder=NS(arm=False,threshold=80,log_path=Path('fixture'),consider=lambda *a:actions.append(a) or outcome,thaw_all=lambda:thawed,summary=lambda:'response fixture')
 notifier=NS(desktop_available=False,threshold=80,log_path=Path('fixture'),notify=lambda *a:False,summary=lambda:'notify fixture')
 assert live.run_live(interval=.1,show_clean=True,once=False,demo=False,notifier=notifier,responder=responder)==130
 text=capsys.readouterr().out
 assert len(actions)==1 and actions[0][0]==2 and 'response fixture' in text and 'notify fixture' in text
 assert 'pid=3' in text and 'clean' in text
