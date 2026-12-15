"""Summarize the independent receipt without choosing cases or changing labels."""
from pathlib import Path
from collections import defaultdict
import json
r=Path(__file__).resolve().parent
v=json.loads((r/'first-run/independent-validation.json').read_text());assert v['passed']
raw=[json.loads(line) for line in (r/'first-run/cases.jsonl').read_text().splitlines()]
inputs={c['id']:c for c in json.loads((r/'inputs.json').read_text())['cases']}
bytes_by_size=defaultdict(list)
for row in raw:
 if row['family']=='honest':bytes_by_size[len(inputs[row['id']]['source_subset'])].append(row['cost'])
report={'cases':len(raw),'policies':v['totals'],'proof_bytes_by_source_subset_size':[
 {'signers':n,'source_subsets':len(costs),'asm_proof_bytes':144,'direct_signature_bytes':n*48,
  'asm_minus_direct_signature_bytes':144-n*48,'includes':'Serialized G2 subset key plus G1 ASM signature versus individual G1 signatures only.',
  'excludes':'Shared registry, full-roster aggregate key, signer description, envelope, membership setup and storage; see separate setup ledger.'}
 for n,costs in sorted(bytes_by_size.items())],
 'setup':[ {k:x[k] for k in ['roster_id','setup_contribution_bytes','inter_member_contribution_bytes','membership_storage_bytes','individual_public_key_bytes']}
  for x in map(json.loads,(r/'first-run/setup.jsonl').read_text().splitlines())],
 'scope':'Authored functional census. No field data, novel cryptographic security proof, wallet integration, constant-time audit or latency improvement.'}
out=r/'SUMMARY.json';assert not out.exists();out.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({'cases':report['cases'],'primary':{p:t['primary_paired'] for p,t in v['totals'].items()},'arms':{p:t['arms'] for p,t in v['totals'].items()}},indent=2))
