import { createHash } from 'node:crypto';
import { writeFileSync, existsSync } from 'node:fs';
import { bls12_381 as bls } from '@noble/curves/bls12-381.js';

const sha = value => createHash('sha256').update(value).digest('hex');
const order = bls.fields.Fr.ORDER;
const families = ['honest', 'add_claim', 'remove_claim', 'altered_message',
  'corrupted_signature', 'changed_epoch', 'changed_roles', 'repeated_claim'];
const rosters = [];
const cases = [];
for (const seed of [20261215, 20261216]) {
  for (const n of [4, 6]) {
    const members = Array.from({ length: n }, (_, j) => {
      const secret = 1n + BigInt(`0x${sha(`roster-room/test-key/v1|${seed}|${n}|${j}`)}`) % (order - 1n);
      return { person: `member-${j + 1}`, test_scalar: secret.toString(),
        public_key: bls.G2.Point.BASE.multiply(secret).toHex() };
    }).sort((a, b) => a.public_key.localeCompare(b.public_key, 'en'));
    const id = `roster-${seed}-${n}`;
    const artifact = sha(`roster-room/artifact/v1|${seed}|${n}`);
    const roles = members.map((_, i) => i === 0 ? 'security' : 'engineering');
    const envelope = ['roster-room/approval/v1', artifact, 1, roles];
    rosters.push({ id, seed, n, members, source_envelope: envelope });
    for (let mask = 1; mask < 2 ** n; mask++) {
      const signed = members.flatMap((_, i) => mask & (1 << i) ? [i] : []);
      for (const family of families) {
        const claim = [...signed];
        const current = structuredClone(envelope);
        if (family === 'add_claim') claim.push(members.findIndex((_, i) => !signed.includes(i)) < 0
          ? n : members.findIndex((_, i) => !signed.includes(i)));
        if (family === 'remove_claim') claim.pop();
        if (family === 'repeated_claim') claim.push(claim[0]);
        if (family === 'altered_message') current[1] = (artifact[0] === '0' ? '1' : '0') + artifact.slice(1);
        if (family === 'changed_epoch') current[2] = 2;
        if (family === 'changed_roles') current[3] = members.map((_, i) => i === n - 1 ? 'security' : 'engineering');
        cases.push({ id: `${id}-s${mask}-${family}`, roster_id: id, family,
          source_subset: signed, claimed_subset: claim, current_envelope: current,
          corrupt_signature: family === 'corrupted_signature' });
      }
    }
  }
}
if (cases.length !== 1248 || rosters.length !== 4) throw Error('Unexpected census');
const payload = JSON.stringify({ schema: 1, public_test_keys_only: true, families, rosters, cases }, null, 2) + '\n';
const target = process.argv[2] || 'inputs.json';
if (existsSync(target)) throw Error(`Refusing to replace ${target}`);
writeFileSync(target, payload);
console.log(JSON.stringify({ path: target, bytes: Buffer.byteLength(payload), sha256: sha(payload), cases: cases.length, rosters: rosters.length }));
