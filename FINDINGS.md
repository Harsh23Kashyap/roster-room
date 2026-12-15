# Roster Room: what changed and what did not

The context-bound ASM review record did not improve approval decisions over a strict individual-signature baseline. Both returned the expected decision on all 1,248 authored cases under each of two policies: zero paired gains, zero losses and 1,248 ties per policy. The equally strict stateless ASM control also ties exactly. The record's contribution is an inspectable application workflow and preserved evidence, not a new acceptance algorithm or cryptographic security result.

## What actually ran

Implemented section 4.2 accountable-subgroup multisignatures from Boneh, Drijvers and Neven (ASIACRYPT 2018) using real BLS12-381 group and pairing operations. Four rosters (sizes 4 and 6, two deterministic public test-key seeds) cover all 156 nonempty source subsets, each with eight variants. All 1,248 cases were evaluated under strict majority and strict majority plus a security-role requirement. The approval message binds artifact digest, epoch and role assignments. These are authored functional inputs, not independent samples of real approvals.

The full group setup computed all per-member contributions rather than skipping to an aggregate secret. A separate checker imports no study, input-generator or policy helpers. It reconstructs the input corpus, deterministic keys, setup contributions, membership keys, combined and individual signature bytes, pairing equations, decisions and cost ledger. It evaluates separate pairings and multiplies their target-group outputs rather than using the runner's pairingBatch call. Both share the same pinned noble-curves primitive: this is independent orchestration, not an independent implementation or audit of elliptic-curve cryptography.

Protocol 09f03da and complete inputs d439660 precede implementation/checker 73b917d. First complete outcomes 3a04193 were preserved before analysis. The independent checker passed all cases and 1,188 distinct equations. A fresh complete run and independent check match setup.jsonl, cases.jsonl, terminal.json and independent-validation.json byte for byte; REPRODUCTION.json retains their hashes. Descriptive elapsed times are excluded from deterministic comparison. No failure or case was removed from this run.

## Decisions

| Method | Majority: correct / 1,248 | False approvals | Majority + security: correct / 1,248 | False approvals |
|---|---:|---:|---:|---:|
| Individual signatures + complete policy | 1,248 | 0 | 1,248 | 0 |
| Stateless ASM + complete policy | 1,248 | 0 | 1,248 | 0 |
| ASM review record + complete policy | 1,248 | 0 | 1,248 | 0 |
| Equation-only diagnostic | 1,146 | 102 | 1,132 | 116 |
| Stale-authorization-cache diagnostic | 1,140 | 108 | 1,168 | 80 |

All arms have zero false rejections on the defined inputs. Strict methods approve 54 cases under majority and 40 under majority plus security. The weak diagnostics do not establish a flaw in the paper. The paper explicitly requires an authorized subset. Equation-only deliberately omits that requirement; the stale cache deliberately omits epoch and role context from its authorization cache key. They illustrate how surrounding application code can violate an otherwise valid integration contract.

Changed-message/epoch/role cases retain the original signature while changing the current envelope. The original honest record may have a valid equation, while the modified current context fails verification. These are replay/mismatch diagnostics under a bound-envelope contract, not a new attack against ASM. The study does not investigate adaptive cryptographic forgeries or prove security.

## Proof size has a crossover

The instantiated subgroup proof contains a 96-byte G2 subset key plus a 48-byte G1 signature: 144 bytes. The direct baseline carries one 48-byte G1 signature per signer. Therefore the aggregate proof is 96 bytes larger for one signer, 48 bytes larger for two, ties for three, then saves 48, 96 and 144 bytes for four, five and six signers. This arithmetic is about proof items only.

Both need an explicit signer description and approval context. Shared registry and group setup are separate. Four-member setup generates 16 contributions totaling 768 bytes (12 inter-member contributions: 576 bytes), 192 bytes of membership keys and a 384-byte individual public-key registry. Six-member setup generates 36 contributions totaling 1,728 bytes (30 inter-member contributions: 1,440 bytes), 288 bytes of membership keys and a 576-byte registry. A changed roster requires new setup. The aggregate roster key adds 96 bytes. No serialization protocol, transport overhead, key-authentication infrastructure or amortization horizon is inferred from this ledger.

## Application and limits

Roster Room is a saved-evidence release-approval desk: identify signers, compare signing/current context, inspect each check, compare controls, try a clearly labeled hypothetical policy and retain a separate local review note and exact evidence export. It performs no live signing and handles no real credentials or assets. Public deterministic test keys must never be used for live approvals.

No new cryptographic construction, security proof, constant-time implementation, production wallet compatibility, side-channel audit, field reliability or latency advantage is claimed. No population confidence interval or p-value applies to this exhaustive authored census. The extension is an auditable application and explicit cost/decision comparison. Current browser coverage and remaining manual QA are recorded separately; website publication is not established by scientific validation.
