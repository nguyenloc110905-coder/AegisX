"""Run all three Python packages, preserve every outcome, then apply the strict gate."""
import argparse,json,os,subprocess,sys
from pathlib import Path
from datetime import datetime,timezone
LAB=Path(__file__).resolve().parents[1]
PROJECTS={'api':'apps/api','agent':'apps/agent','launcher':'tools/launcher'}

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--prepare',action='store_true',help='Create new Linux snapshot/venvs first')
 parser.add_argument('--native-environment',action='store_true',help='Pass native VM evidence settings to guarded tests')
 args=parser.parse_args()
 if sys.platform!='linux' or os.getuid()==0:parser.error('Run as the ordinary Linux test user')
 if args.prepare:subprocess.run([sys.executable,'-B',str(LAB/'scripts/prepare_strict_environment.py')],check=True)
 source=Path(json.loads((LAB/'work/strict-environment.json').read_text())['source'])
 output=LAB/'results'/('STRICT-SESSION-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ'))
 output.mkdir();info={'source':str(source),'status':'RUNNING','stages':[]}
 def save():(output/'session.json').write_text(json.dumps(info,indent=2))
 save();runs=[]
 order=['agent','launcher','api'] if args.native_environment else list(PROJECTS)
 for suite in order:
  project=PROJECTS[suite]
  for phase in ['full','supplemental']:
   pattern='RUN-STRICT-'+phase.upper()+'-'+suite.upper()+'-*'
   before=set((LAB/'results').glob(pattern))
   command=[sys.executable,'-B',str(LAB/'scripts/run_strict_tests.py'),phase,'--suite',suite,'--source',str(source),'--python',str(source/project/'.venv/bin/python')]
   if args.native_environment:command.append('--native-environment')
   result=subprocess.run(command)
   created=set((LAB/'results').glob(pattern))-before
   if len(created)!=1:raise SystemExit('Cannot identify stage evidence; inspect '+str(output))
   run=created.pop();runs.append(run)
   info['stages'].append({'suite':suite,'phase':phase,'exit':result.returncode,'run':str(run)});save()
 # Do not stop at a FAIL: every following suite still has to execute.
 before=set((LAB/'results').glob('STRICT-GATE-*'))
 gate=subprocess.run([sys.executable,'-B',str(LAB/'scripts/strict_acceptance.py'),*[str(path) for path in runs]])
 created=set((LAB/'results').glob('STRICT-GATE-*'))-before
 if len(created)==1:
  path=created.pop();info['gate']=str(path)
  subprocess.run([sys.executable,'-B',str(LAB/'scripts/export_strict_report.py'),str(path/'gate.json')],check=True)
 info.update(status='COMPLETED',gate_exit=gate.returncode);save()
 print('Session:',output)
 return gate.returncode

if __name__=='__main__':raise SystemExit(main())
