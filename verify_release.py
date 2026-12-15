from pathlib import Path
import hashlib,json
r=Path(__file__).resolve().parent
m=json.loads((r/'WEBSITE_RELEASE.json').read_text())
assert set(m)=={str(p.relative_to(r)) for p in (r/'site').rglob('*') if p.is_file()}
for name,expected in m.items():assert hashlib.sha256((r/name).read_bytes()).hexdigest()==expected,name
s=json.loads((r/'SCIENCE_SEAL.json').read_text())['files']
for name,expected in s.items():assert hashlib.sha256((r/name).read_bytes()).hexdigest()==expected,name
assert not (r/'qa').exists()
assert not any(p.suffix.lower()=='.pdf' for p in (r/'sources').rglob('*'))
print(json.dumps({'passed':True,'runtime_files':len(m),'scientific_seals':len(s)}))
