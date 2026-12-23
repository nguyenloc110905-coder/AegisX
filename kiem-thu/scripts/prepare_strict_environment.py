"""Create a fresh Linux snapshot/venvs for strict runs; retain original evidence."""
from pathlib import Path
from datetime import datetime,timezone
import hashlib,json,os,shutil,subprocess,sys
LAB=Path(__file__).resolve().parents[1]
PROJECTS={'api':'apps/api','agent':'apps/agent','launcher':'tools/launcher'}

def main():
 assert sys.platform=='linux' and os.getuid()!=0
 stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
 dest=Path.home()/('aegisx-strict-'+stamp);dest.mkdir()
 source=dest/'source';source.mkdir()
 output=LAB/'results'/('SETUP-STRICT-'+stamp);output.mkdir(parents=True)
 info={'source':str(source),'workspace':str(LAB.parent),'status':'RUNNING','files':{},'steps':[]}
 def save():(output/'setup.json').write_text(json.dumps(info,indent=2))
 for entry in json.loads((LAB/'baseline/source-manifest.json').read_text())['files']:
  f=LAB.parent/entry['path'];data=f.read_bytes();original=hashlib.sha256(data).hexdigest()
  if b'\0' not in data:
   try:data.decode('utf-8');data=data.replace(b'\r\n',b'\n')
   except UnicodeDecodeError:pass
  target=source/entry['path'];target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
  target.chmod(0o755 if entry['executable'] else 0o644)
  info['files'][entry['path']]={'workspace_sha256':original,'linux_sha256':hashlib.sha256(data).hexdigest()}
 save()
 uv=LAB/'work/audit-tools/bin/uv';assert uv.is_file()
 env={k:v for k,v in os.environ.items() if not k.startswith(('UV_','AEGISX_','COVERAGE_')) and k not in {'PYTHONPATH','VIRTUAL_ENV','DATABASE_URL'}}
 env.update(PYTHONDONTWRITEBYTECODE='1',UV_PYTHON='/usr/bin/python3.12',UV_PYTHON_DOWNLOADS='never',UV_CACHE_DIR=str(Path.home()/'aegisx-course-20261215/cache/uv'))
 env['PATH']=str(uv.parent)+os.pathsep+env['PATH']
 def run(label,command):
  print(label,flush=True)
  with (output/(label+'.log')).open('w') as log:r=subprocess.run([str(v) for v in command],cwd=source,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=600)
  info['steps'].append({'name':label,'exit':r.returncode});save()
  return r.returncode
 for suite,project in PROJECTS.items():
  code=run('offline-sync-'+suite,[uv,'sync','--offline','--frozen','--all-groups','--project',project])
  if code:code=run('sync-'+suite,[uv,'sync','--frozen','--all-groups','--project',project])
  if code:raise SystemExit('Setup failed: '+str(output))
  interpreter=source/project/'.venv/bin/python'
  code=run('coverage-'+suite,[uv,'pip','install','--python',interpreter,'coverage==7.18.0'])
  if code:raise SystemExit('Coverage setup failed: '+str(output))
 info['status']='COMPLETE';save()
 pointer=LAB/'work/strict-environment.json';pointer.write_text(json.dumps({'source':str(source),'setup':str(output/'setup.json')},indent=2))
 print('COMPLETE',source,flush=True)

if __name__=='__main__':main()
