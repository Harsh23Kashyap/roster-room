"""Compare deterministic scientific outputs; keep descriptive runtimes separate."""
import json,sys,hashlib
from pathlib import Path
original=Path(sys.argv[1]);repeat=Path(sys.argv[2])
files=['setup.jsonl','cases.jsonl','terminal.json','independent-validation.json']
rows=[]
for name in files:
 a=(original/name).read_bytes();b=(repeat/name).read_bytes()
 rows.append({'path':name,'equal':a==b,'first_sha256':hashlib.sha256(a).hexdigest(),'repeat_sha256':hashlib.sha256(b).hexdigest()})
report={'passed':all(row['equal'] for row in rows),'files':rows,'runtime_excluded':'Descriptive elapsed time is not a deterministic scientific output.'}
print(json.dumps(report,indent=2))
if not report['passed']:raise SystemExit(1)
