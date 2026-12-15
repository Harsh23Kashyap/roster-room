import { bls12_381 as b } from '@noble/curves/bls12-381.js';
import { createHash } from 'node:crypto';

const bytes = value => new TextEncoder().encode(JSON.stringify(value));
const sha = value => createHash('sha256').update(value).digest('hex');
const scalar = value => BigInt(`0x${sha(bytes(value))}`) % b.fields.Fr.ORDER;
const scale = (point, k) => k === 0n ? point.subtract(point) : point.multiply(k);
const sum = (points, Point) => points.reduce((a, p) => a.add(p), Point.ZERO);
const h0 = (apk, envelope) => b.G1.hashToCurve(bytes(['roster-room/H0/v1', apk, envelope]),
  { DST: 'ROSTER_ROOM_H0_BLS12381G1_XMD:SHA-256_SSWU_RO_' });
const h2 = (apk, i) => b.G1.hashToCurve(bytes(['roster-room/H2/v1', apk, i]),
  { DST: 'ROSTER_ROOM_H2_BLS12381G1_XMD:SHA-256_SSWU_RO_' });

export function setup(roster) {
  const keys = roster.members.map(m => b.G2.Point.fromHex(m.public_key));
  keys.forEach(key => key.assertValidity());
  const keyHex = keys.map(key => key.toHex());
  const weights = keyHex.map(key => scalar(['roster-room/H1/v1', key, keyHex]));
  const apk = sum(keys.map((key, i) => scale(key, weights[i])), b.G2.Point);
  const apkHex = apk.toHex();
  const membershipHashes = keys.map((_, i) => h2(apkHex, i));
  const contributions = membershipHashes.map(hash => roster.members.map((member, j) =>
    scale(hash, weights[j] * BigInt(member.test_scalar) % b.fields.Fr.ORDER)));
  const membership = contributions.map(row => sum(row, b.G1.Point));
  const message = h0(apkHex, roster.source_envelope);
  const signatures = roster.members.map(member => message.multiply(BigInt(member.test_scalar)));
  return { roster, apk, membershipHashes, membership, signatures,
    receipt: { roster_id: roster.id, apk: apkHex, weights: weights.map(String),
      membership_keys: membership.map(p => p.toHex()),
      contributions: contributions.map(row => row.map(p => p.toHex())),
      context: roster.source_envelope,
      setup_contribution_bytes: 48 * roster.n ** 2,
      inter_member_contribution_bytes: 48 * roster.n * (roster.n - 1),
      membership_storage_bytes: 48 * roster.n,
      individual_public_key_bytes: 96 * roster.n } };
}

export function proofFor(context, input) {
  const selected = input.source_subset;
  let signature = sum(selected.map(i => context.signatures[i].add(context.membership[i])), b.G1.Point);
  const individual = selected.map(i => ({ index: i, signature: context.signatures[i] }));
  if (input.corrupt_signature) {
    signature = signature.add(b.G1.Point.BASE);
    individual[0] = { index: individual[0].index,
      signature: individual[0].signature.add(b.G1.Point.BASE) };
  }
  const subsetKey = sum(selected.map(i => b.G2.Point.fromHex(context.roster.members[i].public_key)), b.G2.Point);
  return { subset_key: subsetKey.toHex(), signature: signature.toHex(),
    individual: individual.map(s => ({ index: s.index, signature: s.signature.toHex() })) };
}

export function validClaim(claim, n) {
  return claim.length > 0 && new Set(claim).size === claim.length &&
    claim.every(i => Number.isInteger(i) && i >= 0 && i < n);
}

export function policyAllows(claim, envelope, n, policy) {
  return validClaim(claim, n) && claim.length >= Math.floor(n / 2) + 1 &&
    (policy === 'majority' || claim.some(i => envelope[3][i] === 'security'));
}

export function verifier() {
  const memo = new Map();
  const count = { logical_pairing_checks: 0, physical_pairing_checks: 0,
    physical_pairing_terms: 0, memo_hits: 0 };
  function equation(pairs) {
    count.logical_pairing_checks++;
    const key = JSON.stringify(pairs.map(({ g1, g2 }) => [g1.toHex(), g2.toHex()]));
    if (memo.has(key)) { count.memo_hits++; return memo.get(key); }
    pairs.forEach(({ g1, g2 }) => { g1.assertValidity(); g2.assertValidity(); });
    if (pairs.some(({ g1, g2 }) => g1.is0() || g2.is0())) throw Error('Unexpected zero pairing term');
    const value = b.fields.Fp12.eql(b.pairingBatch(pairs), b.fields.Fp12.ONE);
    memo.set(key, value); count.physical_pairing_checks++; count.physical_pairing_terms += pairs.length;
    return value;
  }
  function asm(context, input, proof) {
    if (!validClaim(input.claimed_subset, context.roster.n)) return false;
    const signature = b.G1.Point.fromHex(proof.signature);
    const key = b.G2.Point.fromHex(proof.subset_key);
    const memberSum = sum(input.claimed_subset.map(i => context.membershipHashes[i]), b.G1.Point);
    return equation([{ g1: signature.negate(), g2: b.G2.Point.BASE },
      { g1: h0(context.apk.toHex(), input.current_envelope), g2: key },
      { g1: memberSum, g2: context.apk }]);
  }
  function direct(context, input, proof) {
    const claim = input.claimed_subset;
    if (!validClaim(claim, context.roster.n)) return false;
    const supplied = proof.individual.map(x => x.index);
    if (JSON.stringify([...supplied].sort((a, c) => a - c)) !== JSON.stringify([...claim].sort((a, c) => a - c))) return false;
    const message = h0(context.apk.toHex(), input.current_envelope);
    const checks = proof.individual.map(item => equation([
      { g1: b.G1.Point.fromHex(item.signature).negate(), g2: b.G2.Point.BASE },
      { g1: message, g2: b.G2.Point.fromHex(context.roster.members[item.index].public_key) }]));
    return checks.every(Boolean);
  }
  return { asm, direct, count };
}

export const staleKey = (apk, input, proof) => JSON.stringify([
  apk, input.claimed_subset, input.current_envelope[1], proof.subset_key, proof.signature]);
