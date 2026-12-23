"""Exploration only: compare new component arcs to historical gaps; not acceptance."""
from pathlib import Path
import json
LAB=Path(__file__).resolve().parents[1]
OLD=LAB/'results/RUN-COURSE-COVERAGE-20261216T185259.739106Z'
for suite in ['api','agent','launcher']:
 old=json.loads((OLD/(suite+'-coverage.json')).read_text())
 dirs=sorted((LAB/'results').glob('RUN-STRICT-CLOSURE-'+suite.upper()+'-*'))
 if not dirs:continue
 path=dirs[-1]
 if not (path/'coverage.json').exists():print(suite,'measurement pending');continue
 new=json.loads((path/'coverage.json').read_text())
 indexed={k.split('/src/',1)[-1]:v for k,v in new['files'].items()}
 added=0
 for k,v in old['files'].items():
  fresh=indexed.get(k.split('/src/',1)[-1],{})
  count=len(set(map(tuple,v.get('missing_branches',[]))) & set(map(tuple,fresh.get('executed_branches',[]))))
  if count:print(suite,k.rsplit('/',1)[-1],'new historical gaps exercised',count)
  added+=count
 t=old['totals'];estimate=100*(t['covered_branches']+added)/t['num_branches']
 print(suite,'EXPLORATORY estimate',round(estimate,3),'NOT a new full-suite acceptance result; component run',path.name)
