import { readFileSync, mkdirSync, writeFileSync, appendFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { setup, proofFor, policyAllows, validClaim, verifier, staleKey } from './study.mjs';

const target = process.argv[2];
if (!target) throw Error('Usage: node run_study.mjs NEW_OUTPUT_DIRECTORY');
mkdirSync(target); // Deliberately fail if it already exists; never replace prior results.
const inputBytes = readFileSync('inputs.json');
const frozenHash = '1da93562bb8bdcdc8c8061a5b766da62d90d0e454602f05e435164aebbc6b3d4';
if (createHash('sha256').update(inputBytes).digest('hex') !== frozenHash) throw Error('Frozen input hash mismatch');
const input = JSON.parse(inputBytes);
const policies = ['majority', 'majority_security'];
const check = verifier();
const contexts = new Map();
const stale = new Map();
const started = Date.now();
try {
  for (const roster of input.rosters) {
    const context = setup(roster); contexts.set(roster.id, context);
    appendFileSync(`${target}/setup.jsonl`, JSON.stringify(context.receipt) + '\n');
  }
  for (const item of input.cases.filter(c => c.family === 'honest')) {
    const context = contexts.get(item.roster_id);
    const proof = proofFor(context, item);
    const valid = check.asm(context, item, proof);
    for (const policy of policies) stale.set(`${policy}|${staleKey(context.apk.toHex(), item, proof)}`,
      valid && policyAllows(item.claimed_subset, item.current_envelope, context.roster.n, policy));
  }
  let completed = 0;
  for (const item of input.cases) {
    const context = contexts.get(item.roster_id);
    const proof = proofFor(context, item);
    const asmValid = check.asm(context, item, proof);
    const directValid = check.direct(context, item, proof);
    const decisions = {};
    for (const policy of policies) {
      const allowed = policyAllows(item.claimed_subset, item.current_envelope, context.roster.n, policy);
      const strict = asmValid && allowed;
      const cacheKey = `${policy}|${staleKey(context.apk.toHex(), item, proof)}`;
      decisions[policy] = { individual: directValid && allowed, stateless_asm: strict,
        review_record: strict, equation_only_diagnostic: asmValid,
        stale_cache_diagnostic: stale.has(cacheKey) ? stale.get(cacheKey) : strict };
    }
    appendFileSync(`${target}/cases.jsonl`, JSON.stringify({ id: item.id, roster_id: item.roster_id,
      family: item.family, proof, gates: { distinct_members: validClaim(item.claimed_subset, context.roster.n),
        asm_equation: asmValid, individual_signatures: directValid }, decisions,
      cost: { asm_proof_bytes: 144, individual_signature_bytes: 48 * proof.individual.length,
        claimed_subset_json_bytes: Buffer.byteLength(JSON.stringify(item.claimed_subset)),
        current_envelope_json_bytes: Buffer.byteLength(JSON.stringify(item.current_envelope)) } }) + '\n');
    completed++;
    if (completed % 96 === 0) console.log(JSON.stringify({ event: 'progress', completed, total: input.cases.length }));
  }
  writeFileSync(`${target}/terminal.json`, JSON.stringify({ complete: true, input_sha256: frozenHash,
    rosters: contexts.size, cases: completed, policy_decisions: completed * policies.length,
    cryptographic_checks: check.count }, null, 2) + '\n');
  writeFileSync(`${target}/runtime.json`, JSON.stringify({ node: process.version,
    elapsed_seconds: (Date.now() - started) / 1000, scope: 'Descriptive single-process execution only; not a latency benchmark.' }, null, 2) + '\n');
  console.log(JSON.stringify({ event: 'terminal', cases: completed, checks: check.count }));
} catch (error) {
  writeFileSync(`${target}/FIRST_FAILURE.json`, JSON.stringify({ name: error.name, message: error.message,
    stack: error.stack }, null, 2) + '\n');
  throw error;
}
