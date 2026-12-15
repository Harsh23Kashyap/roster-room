"""Project verified saved evidence into browser case bodies, with no new judgments."""
from pathlib import Path
import hashlib,json
root=Path(__file__).resolve().parent
pack=lambda value:json.dumps(value,separators=(',',':'),ensure_ascii=False).encode()
sha=lambda value:hashlib.sha256(value).hexdigest()
inputs=json.loads((root/'inputs.json').read_text())
validation=json.loads((root/'first-run/independent-validation.json').read_text())
assert validation['passed'] and validation['cases']==1248
results={row['id']:row for row in map(json.loads,(root/'first-run/cases.jsonl').read_text().splitlines())}
rosters={r['id']:r for r in inputs['rosters']}
setups={r['roster_id']:r for r in map(json.loads,(root/'first-run/setup.jsonl').read_text().splitlines())}
out=root/'site/data';out.mkdir(parents=True,exist_ok=True)
index={'schema':1,'cases':[],'chunks':{},'validation':validation,'protocol_commit':'09f03da','inputs_commit':'d439660','implementation_commit':'73b917d','first_outcomes_commit':'3a04193','input_sha256':sha((root/'inputs.json').read_bytes()),'scope':'Exhaustive authored census, not field approvals or a new security proof.'}
bodies=[]
for case in inputs['cases']:
 roster=rosters[case['roster_id']]
 source_id=case['id'].rsplit('-',1)[0]+'-honest'
 # Families have underscores, so the final hyphen delimits the complete family name.
 source=results[source_id]
 body={'input':case,'record':results[case['id']],'source_record':source,
       'roster':{'id':roster['id'],'n':roster['n'],'members':[{'person':m['person'],'public_key':m['public_key']} for m in roster['members']],
                 'source_envelope':roster['source_envelope'],'aggregate_key':setups[roster['id']]['apk']}}
 bodies.append(body)
for start in range(0,len(bodies),48):
 name=f'cases-{start//48:03}.json'
 chunk=bodies[start:start+48];payload=pack(chunk)+b'\n';(out/name).write_bytes(payload);index['chunks'][name]=sha(payload)
 for pos,body in enumerate(chunk):
  c=body['input'];index['cases'].append({'id':c['id'],'family':c['family'],'roster_id':c['roster_id'],'n':body['roster']['n'],'signers':len(c['source_subset']),'chunk':name,'position':pos,'sha256':sha(pack(body))})
payload=pack(index)+b'\n';(out/'index.json').write_bytes(payload)
(root/'site/data-hash.txt').write_text(sha(payload)+'\n')
print(json.dumps({'cases':len(index['cases']),'chunks':len(index['chunks']),'index_sha256':sha(payload),'total_case_bytes':sum((out/n).stat().st_size for n in index['chunks'])}))
