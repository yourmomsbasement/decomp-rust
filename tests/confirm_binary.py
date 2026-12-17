from pathlib import Path
import json,tempfile,sys
from decomp_rust.cli import Project,initialize
from decomp_rust import binary
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
p=Project(Path(sys.argv[1]))
data=json.loads(Path(sys.argv[2]).read_text())
rows=[r for r in data['results'] if r['eligible']]
with tempfile.TemporaryDirectory() as tmp:
 root=Path(tmp)
 initialize(root,p.image)
 trial=Project(root)
 def check(r):
  n=r['function']
  src=(p.root/'runs'/n/r['run']/'candidate.rs').read_text()
  result=trial.verify_fast(n,src)
  assert result['source_sha256']==r['source_sha256'] and result['compiler']==r['compiler']
  assert result['verdict']=='binary_verified'
  r['fast_ms']=result.get('elapsed_ms')
  r['historical_ms']=json.loads((p.root/'runs'/n/r['run']/'result.json').read_text()).get('elapsed_ms')
 with patch.object(trial,'register',side_effect=AssertionError('fixture')),patch.object(trial,'verify',side_effect=AssertionError('replay')),ThreadPoolExecutor(max_workers=4) as pool:
  list(pool.map(check,rows))
 assert not (root/'fixtures').exists()
 assert sum(r['status']=='verified' for r in Project(root).status().values())==len(rows)
data['fixture_free_confirmed']=len(rows)
data['proof_version']=binary.proof_version()
print(len(rows), 'fixture-free matches confirmed')
Path(sys.argv[3]).write_text(json.dumps(data,indent=2))
