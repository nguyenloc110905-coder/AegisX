"""Combine ONLY new full/supplemental runs on identical source; fail on any skip."""
import argparse,hashlib,json,os,shutil,subprocess,sys
from pathlib import Path
from datetime import datetime,timezone
LAB=Path(__file__).resolve().parents[1]
PROJECTS={'api':'apps/api','agent':'apps/agent','launcher':'tools/launcher'}
ORIGINAL_COUNTS={'api':1148,'agent':452,'launcher':256}

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('runs',nargs='+',type=Path)
 args=p.parse_args()
 records=[(path,json.loads((path/'run.json').read_text())) for path in args.runs]
 output=LAB/'results'/('STRICT-GATE-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ'))
 output.mkdir();report={'runs':[str(path) for path,_ in records],'suites':{},'accepted':True}
 for suite,project in PROJECTS.items():
  chosen=[(path,record) for path,record in records if record['suite']==suite]
  issues=[]
  if len(chosen)!=2 or {r['phase'] for _,r in chosen}!={'full','supplemental'}:
   issues.append('requires exactly one complete original run and one complete supplemental run')
  if not chosen:
   report['suites'][suite]={'issues':issues};report['accepted']=False;continue
  reference=chosen[0][1]
  current_source={str(f.relative_to(LAB.parent)) for f in (LAB.parent/project/'src').rglob('*.py')}
  if current_source!=set(reference['source_files']):issues.append('workspace source file inventory differs from tested snapshot')
  for relative,digest in reference['source_files'].items():
   workspace=LAB.parent/relative
   if not workspace.is_file() or hashlib.sha256(workspace.read_bytes().replace(b'\r\n',b'\n')).hexdigest()!=digest:
    issues.append('workspace source differs from tested snapshot: '+relative)
  for path,record in chosen:
   if record['source_files']!=reference['source_files'] or record['source']!=reference['source']:issues.append('source revision mismatch')
   if record['status']!='COMPLETED' or not record['source_unchanged'] or not record['test_source_unchanged']:issues.append('incomplete or mutated run')
   counts=record.get('junit',{})
   def workspace_test(test):
    return LAB.parent/test.relative_to(Path(record['source'])) if test.is_relative_to(Path(record['source'])) else test
   expected_tests={str(workspace_test(Path(filename))) for filename in record['test_source_files']}
   actual_tests=set()
   arguments=record['command'][record['command'].index('pytest')+1:]
   for target in arguments:
    if target.startswith('-'):break
    test=Path(target) if Path(target).is_absolute() else Path(record['source'])/target
    test=workspace_test(test)
    actual_tests.update(str(f) for f in (test.rglob('*.py') if test.is_dir() else [test]))
   if actual_tests!=expected_tests:issues.append('current test file inventory differs from executed collection')
   for filename,digest in record['test_source_files'].items():
    test=Path(filename)
    if test.is_relative_to(Path(record['source'])):
     test=LAB.parent/test.relative_to(Path(record['source']))
     content=test.read_bytes().replace(b'\r\n',b'\n') if test.is_file() else b''
    else:content=test.read_bytes() if test.is_file() else b''
    if hashlib.sha256(content).hexdigest()!=digest:issues.append('current test differs from executed test: '+filename)
   if record['phase']=='full' and counts.get('tests')!=ORIGINAL_COUNTS[suite]:issues.append('original collection count changed; review manifest before acceptance')
   if record['phase']=='supplemental' and counts.get('tests',0)==0:issues.append('empty supplemental collection')
   if record['pytest_exit_code']!=0 or counts.get('failure',0) or counts.get('error',0):issues.append(path.name+': test failure/error')
   if counts.get('skipped',0):issues.append(path.name+': '+str(counts['skipped'])+' skipped')
  dest=output/suite;dest.mkdir()
  for i,(path,_) in enumerate(chosen):shutil.copyfile(path/'.coverage',dest/('.coverage.input'+str(i)))
  config=dest/'coveragerc'
  config.write_text('[run]\nbranch = True\nsource = '+str(Path(reference['source'])/project/'src')+'\ndata_file = '+str(dest/'.coverage')+'\n')
  env={**os.environ,'COVERAGE_RCFILE':str(config)}
  python=Path(reference['source'])/project/'.venv/bin/python'
  with (dest/'combine.log').open('w') as log:
   for command in [['combine','--keep',str(dest)],['json','-o',str(dest/'coverage.json')],['html','-d',str(dest/'html')]]:
    subprocess.run([str(python),'-m','coverage',*command],env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
  data=json.loads((dest/'coverage.json').read_text());totals=data['totals']
  branch=100*totals['covered_branches']/totals['num_branches']
  statement=100*totals['covered_lines']/totals['num_statements']
  if branch<=90:issues.append('branch coverage must exceed 90%')
  if statement<=90 or totals['percent_covered']<=90:issues.append('statement/combined coverage must exceed 90%')
  result={'branch_percent':branch,'statement_percent':statement,'combined_percent':totals['percent_covered'],
   'tests':sum(r.get('junit',{}).get('tests',0) for _,r in chosen),
   'passed':sum(r.get('junit',{}).get('passed',0) for _,r in chosen),
   'skipped':sum(r.get('junit',{}).get('skipped',0) for _,r in chosen),'issues':issues}
  report['suites'][suite]=result
  if issues:report['accepted']=False
 (output/'gate.json').write_text(json.dumps(report,indent=2))
 print(output.name);print(json.dumps(report,indent=2))
 return 0 if report['accepted'] else 1

if __name__=='__main__':raise SystemExit(main())
