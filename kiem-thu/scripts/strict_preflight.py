"""Read-only local inventory; never prints environment variables or DB credentials."""
from pathlib import Path
import os,shutil,subprocess,json,platform

def main():
 home=Path.home()
 report={'user':os.getuid(),'groups':os.getgroups(),'kernel':platform.release(),
  'kvm_present':Path('/dev/kvm').exists(),'kvm_access':os.access('/dev/kvm',os.R_OK|os.W_OK),
  'tools':{n:shutil.which(n) for n in ['python3.12','uv','qemu-system-x86_64','qemu-img','cloud-localds','curl']},'interpreters':{}}
 for name,project in {'api':'apps/api','agent':'apps/agent','launcher':'tools/launcher'}.items():
  path=home/'aegisx-baseline/source'/project/'.venv/bin/python'
  run=subprocess.run([str(path),'-c','import sys,pytest,coverage; print(sys.version.split()[0],pytest.__version__,coverage.__version__)'],capture_output=True,text=True,timeout=15)
  report['interpreters'][name]={'path':str(path),'exit':run.returncode,'versions':run.stdout.strip()}
 report['existing_native_reports']=[str(p) for folder in [home/'aegisx-baseline',home/'aegisx-course-20261215'] for p in folder.glob('*native*report*')]
 print(json.dumps(report,indent=2))

if __name__=='__main__':main()
