"""New evidence only: retain failures/skips; never overwrite course acceptance."""
import argparse,hashlib,json,os,platform,subprocess,sys
from urllib.parse import urlsplit,urlunsplit
from datetime import datetime,timezone
from pathlib import Path
from xml.etree import ElementTree as E
LAB=Path(__file__).resolve().parents[1]
PROJECTS={'api':'apps/api','agent':'apps/agent','launcher':'tools/launcher'}

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('phase',choices=['before','retest','unit','closure','full','supplemental'])
 p.add_argument('--suite',choices=PROJECTS,default='api')
 p.add_argument('--source',type=Path,default=LAB.parent)
 p.add_argument('--python',type=Path)
 p.add_argument('--fresh',action='store_true')
 p.add_argument('--native-environment',action='store_true',help='Retain explicit AEGISX_NATIVE_* settings only in an actual disposable Linux VM')
 p.add_argument('--instrument-subprocesses',action=argparse.BooleanOptionalAction,default=None,help='Default off for API timing contracts; on for agent/launcher')
 args=p.parse_args()
 if sys.platform!='linux' or os.getuid()==0:p.error('Ordinary Linux test user required')
 if args.native_environment:
  marker=Path('/etc/aegisx-disposable-lab')
  if not marker.is_file() or 'disposable=true' not in marker.read_text():p.error('Native execution requires the actual disposable VM marker')
  if subprocess.run(['/usr/bin/systemd-detect-virt','--vm'],capture_output=True).returncode:p.error('Native execution requires an actual VM')
 source=args.source.resolve();project=PROJECTS[args.suite]
 if args.fresh:source=Path(json.loads((LAB/'work/strict-environment.json').read_text())['source'])
 interpreter=args.python or (source/project/'.venv/bin/python' if args.fresh else Path.home()/'aegisx-baseline/source'/project/'.venv/bin/python')
 stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ')
 output=LAB/'results'/('RUN-STRICT-'+args.phase.upper()+'-'+args.suite.upper()+'-'+stamp)
 output.mkdir(parents=True)
 env={k:v for k,v in os.environ.items() if not k.startswith(('AEGISX_','COVERAGE_')) and k not in {'DATABASE_URL','VIRTUAL_ENV','PYTHONPATH'}}
 if args.native_environment:env.update({k:v for k,v in os.environ.items() if k.startswith('AEGISX_NATIVE_')})
 env.update(PYTHONDONTWRITEBYTECODE='1',PYTHONPATH=os.pathsep.join(str(source/pr/'src') for pr in PROJECTS.values()))
 if args.phase in {'before','retest'}:targets=[str(LAB/'tests-independent/api/test_ingestion_risks.py')]
 elif args.phase=='unit':targets={'api':['apps/api/tests/detection','apps/api/tests/correlation/test_engine.py'],'agent':['apps/agent/tests/test_config.py','apps/agent/tests/test_local_policy.py','apps/agent/tests/realtime/test_protocol.py'],'launcher':['tools/launcher/tests/test_state.py']}[args.suite]
 elif args.phase=='full':targets=[str(source/project/'tests')]
 elif args.phase=='supplemental':targets=[str(LAB/'tests-course'/args.suite),str(LAB/'tests-closure'/args.suite)]+([str(LAB/'tests-independent'/args.suite)] if args.suite in {'api','agent'} else [])
 else:targets=[str(LAB/'tests-closure'/args.suite)]
 config=output/'coveragerc'
 instrument_subprocesses=args.instrument_subprocesses if args.instrument_subprocesses is not None else args.suite!='api'
 patch='patch = subprocess\n' if instrument_subprocesses else ''
 config.write_text(f'[run]\nbranch = True\nparallel = True\n{patch}source = {source/project/"src"}\ndata_file = {output}/.coverage\n[report]\nshow_missing = True\n')
 env['COVERAGE_RCFILE']=str(config)
 command=[str(interpreter),'-B','-m','coverage','run','-m','pytest',*targets,'-v','-ra','-p','no:cacheprovider','-o','faulthandler_timeout=120','-o','asyncio_mode=auto','-o','asyncio_default_fixture_loop_scope=function','--junitxml='+str(output/'junit.xml')]
 files={str(f.relative_to(source)):hashlib.sha256(f.read_bytes()).hexdigest() for f in (source/project/'src').rglob('*.py')}
 info={'run_id':output.name,'status':'RUNNING','source':str(source),'source_files':files,'command':command,'utc_start':datetime.now(timezone.utc).isoformat(),'platform':platform.platform(),'suite':args.suite,'phase':args.phase,'native_environment':args.native_environment,'instrument_subprocesses':instrument_subprocesses}
 def save():(output/'run.json').write_text(json.dumps(info,indent=2))
 info['test_source_files']={}
 for target in targets:
  path=Path(target) if Path(target).is_absolute() else source/target
  for f in (path.rglob('*.py') if path.is_dir() else [path]):
   info['test_source_files'][str(f)]=hashlib.sha256(f.read_bytes()).hexdigest()
 if args.phase=='full' and args.suite=='api':
  admin=(LAB/'work/postgres/url.txt').read_text().strip();assert urlsplit(admin).path=='/aegisx_test'
  db='aegisx_strict_'+stamp.replace('.','_').lower()+'_test'
  setup="import asyncio,asyncpg,os\nasync def main():\n c=await asyncpg.connect(os.environ['STRICT_ADMIN'].replace('postgresql+asyncpg://','postgresql://'),timeout=15)\n assert await c.fetchval('SELECT current_database()')=='aegisx_test'\n await c.execute('CREATE DATABASE '+os.environ['STRICT_DB'])\n await c.close()\nasyncio.run(main())\n"
  with (output/'database-setup.log').open('w') as log:
   created=subprocess.run([str(interpreter),'-c',setup],env={**env,'STRICT_ADMIN':admin,'STRICT_DB':db},stdout=log,stderr=subprocess.STDOUT,timeout=30)
  if created.returncode:raise SystemExit('Database setup failed; see '+str(output/'database-setup.log'))
  pg=urlunsplit(urlsplit(admin)._replace(path='/'+db));env['AEGISX_TEST_POSTGRES_URL']=pg;info['database']=db
  with (output/'migration.log').open('w') as log:
   migrated=subprocess.run([str(interpreter),'-m','alembic','-c',str(source/project/'alembic.ini'),'upgrade','head'],cwd=source/project,env={**env,'DATABASE_URL':pg},stdout=log,stderr=subprocess.STDOUT,timeout=120)
  if migrated.returncode:raise SystemExit('Migration failed; see '+str(output/'migration.log'))
 save();print('RUNNING',output.name,flush=True)
 with (output/'console.log').open('w') as log:r=subprocess.run(command,cwd=source,env=env,stdout=log,stderr=subprocess.STDOUT)
 info['pytest_exit_code']=r.returncode
 if (output/'junit.xml').exists():
  cases=list(E.parse(output/'junit.xml').getroot().iter('testcase'))
  counts={k:sum(c.find(k) is not None for c in cases) for k in ['failure','error','skipped']}
  counts.update(tests=len(cases),passed=len(cases)-sum(counts.values()));info['junit']=counts
 for action in ['combine','json','html']:
  dest=['--keep'] if action=='combine' else ['-o',str(output/'coverage.json')] if action=='json' else ['-d',str(output/'html')]
  with (output/('coverage-'+action+'.log')).open('w') as log:
   subprocess.run([str(interpreter),'-m','coverage',action,*dest],cwd=source,env=env,stdout=log,stderr=subprocess.STDOUT)
 info['source_unchanged']=all(hashlib.sha256((source/f).read_bytes()).hexdigest()==digest for f,digest in files.items())
 info['test_source_unchanged']=all(hashlib.sha256(Path(f).read_bytes()).hexdigest()==digest for f,digest in info['test_source_files'].items())
 info.update(status='COMPLETED',utc_end=datetime.now(timezone.utc).isoformat())
 save();print(json.dumps({k:v for k,v in info.items() if k not in {'source_files','test_source_files','command'}},indent=2),flush=True)
 return r.returncode

if __name__=='__main__':raise SystemExit(main())
