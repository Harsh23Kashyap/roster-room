// Deliberately imports no study, generator, policy or scoring helper.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { bls12_381 as curve } from '@noble/curves/bls12-381.js';

const directory = process.argv[2];
if (!directory) throw Error('Usage: node independent_check.mjs OUTPUT_DIRECTORY');
const ensure = (condition, why) => { if (!condition) throw Error(why); };
const digest = value => createHash('sha256').update(value).digest('hex');
const encode = value => new TextEncoder().encode(JSON.stringify(value));
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const getLines = path => readFileSync(path, 'utf8').trim().split('\n').map(line => JSON.parse(line));
const raw = readFileSync('inputs.json');
ensure(digest(raw) === '1da93562bb8bdcdc8c8061a5b766da62d90d0e454602f05e435164aebbc6b3d4', 'Input bytes changed');
const inputs = JSON.parse(raw);
const terminal = JSON.parse(readFileSync(`${directory}/terminal.json`));
ensure(terminal.complete && terminal.cases === 1248 && terminal.policy_decisions === 2496, 'Incomplete run');
const rows = getLines(`${directory}/cases.jsonl`);
const setups = getLines(`${directory}/setup.jsonl`);
ensure(rows.length === 1248 && new Set(rows.map(r => r.id)).size === 1248, 'Missing/duplicate result');
ensure(setups.length === 4, 'Missing setup');
const resultById = new Map(rows.map(r => [r.id, r]));
const setupById = new Map(setups.map(r => [r.roster_id, r]));
const addPoints = (values, P) => { let sum = P.ZERO; for (const value of values) sum = sum.add(value); return sum; };
const mul = (p, s) => s === 0n ? p.subtract(p) : p.multiply(s);
const hashPoint = (kind, key, value) => curve.G1.hashToCurve(encode([
  `roster-room/${kind}/v1`, key, value]), { DST: `ROSTER_ROOM_${kind}_BLS12381G1_XMD:SHA-256_SSWU_RO_` });
const claimsValid = (list, n) => list.length > 0 && list.every(i => Number.isInteger(i) && i >= 0 && i < n) &&
  list.every((value, i) => list.indexOf(value) === i);
const allowed = (list, env, n, name) => claimsValid(list, n) && list.length > n / 2 &&
  (name === 'majority' || list.map(i => env[3][i]).includes('security'));
const pairingMemo = new Map();
function paired(terms) {
  const tag = JSON.stringify(terms.map(t => [t.g1.toHex(), t.g2.toHex()]));
  if (pairingMemo.has(tag)) return pairingMemo.get(tag);
  terms.forEach(t => { t.g1.assertValidity(); t.g2.assertValidity(); });
  // Separate pairings and target-group multiplication, rather than study.pairingBatch.
  let product = curve.fields.Fp12.ONE;
  for (const t of terms) product = curve.fields.Fp12.mul(product, curve.pairing(t.g1, t.g2));
  const answer = curve.fields.Fp12.eql(product, curve.fields.Fp12.ONE);
  pairingMemo.set(tag, answer); return answer;
}
const checkedRosters = new Map();
for (const roster of inputs.rosters) {
  const { seed, n, members } = roster;
  ensure([20261215, 20261216].includes(seed) && [4, 6].includes(n), 'Unexpected roster');
  ensure(roster.id === `roster-${seed}-${n}` && members.length === n, 'Roster naming');
  const recreated = [];
  for (let j = 0; j < n; j++) {
    const sk = 1n + BigInt(`0x${digest(`roster-room/test-key/v1|${seed}|${n}|${j}`)}`) % (curve.fields.Fr.ORDER - 1n);
    recreated.push({ person: `member-${j + 1}`, test_scalar: String(sk), public_key: curve.G2.Point.BASE.multiply(sk).toHex() });
  }
  recreated.sort((a, b) => a.public_key < b.public_key ? -1 : a.public_key > b.public_key ? 1 : 0);
  ensure(same(recreated, members), `Key derivation/order ${roster.id}`);
  const roles = Array.from({ length: n }, (_, i) => i === 0 ? 'security' : 'engineering');
  const sourceEnvelope = ['roster-room/approval/v1', digest(`roster-room/artifact/v1|${seed}|${n}`), 1, roles];
  ensure(same(sourceEnvelope, roster.source_envelope), 'Source envelope reconstruction');
  const publicKeys = members.map(m => curve.G2.Point.fromHex(m.public_key));
  const hexKeys = members.map(m => m.public_key);
  const weights = hexKeys.map(key => BigInt(`0x${digest(encode(['roster-room/H1/v1', key, hexKeys]))}`) % curve.fields.Fr.ORDER);
  const apk = addPoints(publicKeys.map((key, i) => mul(key, weights[i])), curve.G2.Point);
  const receipt = setupById.get(roster.id);
  ensure(receipt && receipt.apk === apk.toHex() && same(receipt.weights, weights.map(String)), 'Aggregate key mismatch');
  const hashes = publicKeys.map((_, i) => hashPoint('H2', apk.toHex(), i));
  const membership = hashes.map((point, i) => {
    const contributions = members.map((member, j) => mul(point,
      weights[j] * BigInt(member.test_scalar) % curve.fields.Fr.ORDER));
    ensure(same(contributions.map(p => p.toHex()), receipt.contributions[i]), 'Setup contribution mismatch');
    const key = addPoints(contributions, curve.G1.Point);
    ensure(key.toHex() === receipt.membership_keys[i], 'Membership-key mismatch');
    ensure(paired([{ g1: key.negate(), g2: curve.G2.Point.BASE }, { g1: point, g2: apk }]), 'Membership equation');
    return key;
  });
  ensure(receipt.setup_contribution_bytes === 48 * n * n && receipt.inter_member_contribution_bytes === 48 * n * (n - 1), 'Setup byte accounting');
  ensure(receipt.membership_storage_bytes === 48 * n && receipt.individual_public_key_bytes === 96 * n, 'Registry byte accounting');
  checkedRosters.set(roster.id, { roster, apk, publicKeys, hashes, membership });
}
const variants = ['honest', 'add_claim', 'remove_claim', 'altered_message', 'corrupted_signature', 'changed_epoch', 'changed_roles', 'repeated_claim'];
const reconstructedCases = [];
for (const roster of inputs.rosters) {
  for (let bits = 1; bits < 2 ** roster.n; bits++) {
    const signed = [];
    for (let bit = 0; bit < roster.n; bit++) if ((bits >> bit) % 2) signed.push(bit);
    for (const family of variants) {
      const claimed = signed.slice(); const env = JSON.parse(JSON.stringify(roster.source_envelope));
      if (family === 'add_claim') { let extra = 0; while (signed.includes(extra)) extra++; claimed.push(extra); }
      if (family === 'remove_claim') claimed.splice(claimed.length - 1, 1);
      if (family === 'repeated_claim') claimed.push(signed[0]);
      if (family === 'changed_epoch') env[2]++;
      if (family === 'changed_roles') env[3] = env[3].map((_, i) => i === roster.n - 1 ? 'security' : 'engineering');
      if (family === 'altered_message') env[1] = `${env[1].startsWith('0') ? '1' : '0'}${env[1].substring(1)}`;
      reconstructedCases.push({ id: `${roster.id}-s${bits}-${family}`, roster_id: roster.id, family,
        source_subset: signed, claimed_subset: claimed, current_envelope: env, corrupt_signature: family === 'corrupted_signature' });
    }
  }
}
ensure(same(reconstructedCases, inputs.cases), 'Full input reconstruction mismatch');
const policies = ['majority', 'majority_security'];
const metric = () => ({ correct: 0, false_approvals: 0, false_rejections: 0, approvals: 0 });
const totals = Object.fromEntries(policies.map(p => [p, { cases: 0, positives: 0,
  arms: Object.fromEntries(['individual', 'stateless_asm', 'review_record', 'equation_only_diagnostic', 'stale_cache_diagnostic'].map(a => [a, metric()])),
  primary_paired: { gains: 0, losses: 0, ties: 0 }, families: {} }]));
const stale = new Map();
const staleTag = (policy, apk, c, proof) => JSON.stringify([policy, apk, c.claimed_subset,
  c.current_envelope[1], proof.subset_key, proof.signature]);
for (const c of reconstructedCases.filter(c => c.family === 'honest')) {
  const context = checkedRosters.get(c.roster_id);
  const saved = resultById.get(c.id);
  for (const p of policies) stale.set(staleTag(p, context.apk.toHex(), c, saved.proof),
    allowed(c.source_subset, context.roster.source_envelope, context.roster.n, p));
}
let count = 0;
for (const c of reconstructedCases) {
  const saved = resultById.get(c.id); const context = checkedRosters.get(c.roster_id);
  ensure(saved && saved.family === c.family && saved.roster_id === c.roster_id, 'Result identity mismatch');
  const { roster, apk, publicKeys, hashes, membership } = context;
  const sourcePoint = hashPoint('H0', apk.toHex(), roster.source_envelope);
  const expectedDirect = c.source_subset.map((i, j) => ({ index: i,
    point: sourcePoint.multiply(BigInt(roster.members[i].test_scalar)).add(
      c.corrupt_signature && j === 0 ? curve.G1.Point.BASE : curve.G1.Point.ZERO) }));
  let combined = addPoints(c.source_subset.map(i => sourcePoint.multiply(BigInt(roster.members[i].test_scalar)).add(membership[i])), curve.G1.Point);
  if (c.corrupt_signature) combined = combined.add(curve.G1.Point.BASE);
  const pk = addPoints(c.source_subset.map(i => publicKeys[i]), curve.G2.Point);
  ensure(same(saved.proof, { subset_key: pk.toHex(), signature: combined.toHex(),
    individual: expectedDirect.map(item => ({ index: item.index, signature: item.point.toHex() })) }), 'Saved signature bytes mismatch');
  const wellFormed = claimsValid(c.claimed_subset, roster.n);
  const currentPoint = hashPoint('H0', apk.toHex(), c.current_envelope);
  const asmValid = wellFormed && paired([
    { g1: curve.G1.Point.fromHex(saved.proof.signature).negate(), g2: curve.G2.Point.BASE },
    { g1: currentPoint, g2: curve.G2.Point.fromHex(saved.proof.subset_key) },
    { g1: addPoints(c.claimed_subset.map(i => hashes[i]), curve.G1.Point), g2: apk }]);
  const directSet = saved.proof.individual.map(item => item.index).sort((a, b) => a - b);
  const sameSet = same(directSet, c.claimed_subset.slice().sort((a, b) => a - b));
  const directValid = wellFormed && sameSet && saved.proof.individual.map(item => paired([
    { g1: curve.G1.Point.fromHex(item.signature).negate(), g2: curve.G2.Point.BASE },
    { g1: currentPoint, g2: publicKeys[item.index] }])).every(Boolean);
  ensure(same(saved.gates, { distinct_members: wellFormed, asm_equation: asmValid, individual_signatures: directValid }), 'Gate mismatch');
  ensure(same(saved.cost, { asm_proof_bytes: 144, individual_signature_bytes: c.source_subset.length * 48,
    claimed_subset_json_bytes: Buffer.byteLength(JSON.stringify(c.claimed_subset)),
    current_envelope_json_bytes: Buffer.byteLength(JSON.stringify(c.current_envelope)) }), 'Cost mismatch');
  for (const p of policies) {
    const policy = allowed(c.claimed_subset, c.current_envelope, roster.n, p);
    const strict = asmValid && policy;
    const cacheKey = staleTag(p, apk.toHex(), c, saved.proof);
    const predicted = { individual: directValid && policy, stateless_asm: strict, review_record: strict,
      equation_only_diagnostic: asmValid, stale_cache_diagnostic: stale.has(cacheKey) ? stale.get(cacheKey) : strict };
    ensure(same(saved.decisions[p], predicted), `Decision mismatch ${c.id} ${p}`);
    const truthful = !c.corrupt_signature && same(c.claimed_subset, c.source_subset) &&
      same(c.current_envelope, roster.source_envelope) && allowed(c.source_subset, c.current_envelope, roster.n, p);
    const total = totals[p]; total.cases++; if (truthful) total.positives++;
    total.families[c.family] ??= { cases: 0, positives: 0, arms: Object.fromEntries(Object.keys(predicted).map(a => [a, metric()])) };
    const family = total.families[c.family]; family.cases++; if (truthful) family.positives++;
    for (const [arm, value] of Object.entries(predicted)) for (const obj of [total.arms[arm], family.arms[arm]]) {
      if (value === truthful) obj.correct++;
      if (value) obj.approvals++;
      if (value && !truthful) obj.false_approvals++;
      if (!value && truthful) obj.false_rejections++;
    }
    if (predicted.individual === predicted.review_record) total.primary_paired.ties++;
    else if (predicted.review_record === truthful) total.primary_paired.gains++;
    else total.primary_paired.losses++;
  }
  count++;
  if (count % 96 === 0) console.log(JSON.stringify({ event: 'independent_progress', checked: count, total: 1248 }));
}
const report = { passed: true, cases: count, roster_setups: 4, policy_decisions: 2496,
  independently_reconstructed_inputs: true, membership_and_signature_bytes_checked: true,
  independent_pairing_equations: pairingMemo.size,
  shared_primitive_limitation: 'Same pinned noble-curves primitive; independent orchestration and separate pairing products, not a second-library audit.', totals };
const output = `${directory}/independent-validation.json`;
ensure(!existsSync(output), 'Refusing to replace independent receipt');
writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify({ passed: true, cases: count, equations: pairingMemo.size }));
