import json
import os
from pathlib import Path
import subprocess

ROOT = Path('/mnt/d/IT/ITCLASS/KTPM/BTL/AegisX/kiem-thu/work/ci-pr-1')
OUTPUT = ROOT.parent / 'ci-review'
VENV_SOURCE = Path('/home/aegisx-test/aegisx-baseline/source')
PROJECTS = {'api': 'apps/api', 'agent': 'apps/agent', 'launcher': 'tools/launcher'}
results = {}
env = {k: v for k, v in os.environ.items()
       if not k.startswith('AEGISX_') and k not in ('DATABASE_URL', 'VIRTUAL_ENV', 'PYTHONPATH')}
env.update(PYTHONDONTWRITEBYTECODE='1')
for name, project in PROJECTS.items():
    interpreter = VENV_SOURCE / project / '.venv/bin/python'
    commands = {
        'ruff': [str(interpreter), '-B', '-m', 'ruff', 'check', 'src', 'tests',
                 '--cache-dir', '/home/aegisx-test/ci-review-cache/ruff-' + name],
        'mypy': [str(interpreter), '-B', '-m', 'mypy',
                 '--cache-dir', '/home/aegisx-test/ci-review-cache/mypy-' + name],
    }
    for check, command in commands.items():
        key = name + '-' + check
        with (OUTPUT / (key + '.log')).open('w', encoding='utf-8') as stream:
            result = subprocess.run(command, cwd=ROOT / project, env=env,
                                    stdout=stream, stderr=subprocess.STDOUT, check=False)
        results[key] = {'exit_code': result.returncode, 'command': command}
        (OUTPUT / 'static-results.json').write_text(json.dumps(results, indent=2), encoding='utf-8')
        print(key, result.returncode, flush=True)
