"""Read-back all projected cases against the original saved study, independently."""
import json,hashlib
from pathlib import Path
r=Path(__file__).resolve().parent
h=lambda b:hashlib.sha256(b).hexdigest()
index_bytes=(r/'site/data/index.json').read_bytes()
assert h(index_bytes)==(r/'site/data-hash.txt').read_text().strip()
index=json.loads(index_bytes)
original_inputs={c['id']:c for c in json.loads((r/'inputs.json').read_text())['cases']}
original_results={c['id']:c for c in map(json.loads,(r/'first-run/cases.jsonl').read_text().splitlines())}
original_rosters={c['id']:c for c in json.loads((r/'inputs.json').read_text())['rosters']}
chunks={}
for name,expected in index['chunks'].items():
 raw=(r/'site/data'/name).read_bytes();assert h(raw)==expected;chunks[name]=json.loads(raw)
seen=set()
for row in index['cases']:
 assert row['id'] not in seen;seen.add(row['id']);body=chunks[row['chunk']][row['position']]
 assert h(json.dumps(body,separators=(',',':'),ensure_ascii=False).encode())==row['sha256']
 assert body['input']==original_inputs[row['id']]
 assert body['record']==original_results[row['id']]
 source_id=row['id'].rsplit('-',1)[0]+'-honest'
 assert body['source_record']==original_results[source_id]
 roster=original_rosters[body['input']['roster_id']]
 assert body['roster']['source_envelope']==roster['source_envelope']
 assert body['roster']['members']==[{'person':m['person'],'public_key':m['public_key']} for m in roster['members']]
 assert (row['family'],row['n'],row['signers'])==(body['input']['family'],roster['n'],len(body['input']['source_subset']))
assert seen==set(original_inputs)==set(original_results) and len(seen)==1248
print(json.dumps({'passed':True,'projected_saved_cases':len(seen),'all_inputs_results_source_records_and_member_lists_equal':True}))
