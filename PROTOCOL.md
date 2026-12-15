# Roster Room: prospective protocol

This protocol is committed before implementation or scored outcomes. Related work is Boneh, Drijvers and Neven, *Compact Multi-Signatures for Smaller Blockchains* (ASIACRYPT 2018), specifically section 4.2 ASM. Full source-reading coverage and acquisition limits are in SOURCE_READING.md.

## Question and primary comparison

Can a source-bound release-approval record preserve a valid subset signature's roster, epoch and role-policy context without changing the decisions of an equally strict verifier using individual BLS signatures? The primary comparison is the context-bound ASM review record versus direct individually verified signatures over the identical envelope and current policy. Decision parity is a useful result; no superiority is presumed. A second equally strict, stateless ASM verifier controls for the review-record presentation. A diagnostic equation-only arm and an explicitly nonconforming stale-authorization-cache arm may illustrate missing application checks, but are never evidence of a flaw in the paper's complete verifier or the only comparators.

## Frozen corpus

Use roster sizes n in {4,6}, seed labels {20261215,20261216}, and every nonempty subset of each roster. This gives 2*(15+63)=156 source subsets. Generate exactly eight variants for each source subset: honest, add_claim, remove_claim, altered_message, corrupted_signature, changed_epoch, changed_roles, repeated_claim. Total 1,248 cases, evaluated under two policies: majority threshold; majority plus the security role. No cases are discarded for failure or difficulty.

Member j has public deterministic test scalar 1 + SHA256(UTF8(`roster-room/test-key/v1|seed|n|j`)) mod (r-1), where r is the BLS12-381 scalar order. These are public test-only keys, never production credentials. Sort members by compressed G2 public-key bytes, retaining stable person labels. The original security role belongs to sorted member 0; changed_roles moves it to sorted member n-1. Epoch changes from 1 to 2 without changing keys. The artifact digest is SHA256(UTF8(`roster-room/artifact/v1|seed|n`)). The source approval binds artifact digest, epoch 1 and original role assignments. Policies are verifier parameters, not mutable facts inferred from a signature.

For each variant retain the originally signing subset and a separate claimed index list. add_claim appends the smallest absent index, or index n if all members signed. remove_claim removes the largest claimed index, possibly producing empty. repeated_claim appends the first claimed index; it must be rejected as a non-set without silently deduplicating. altered_message changes the artifact digest's first hex nibble to a different value. corrupted_signature adds the G1 generator to the combined ASM signature and to the first individual signature. changed_epoch and changed_roles change the current envelope while retaining original signatures. All other inputs remain identical. Hash and publish the complete input manifest before scoring.

## Cryptographic instantiation

Pin @noble/curves 2.5.0 and its dependency lock. G1 signatures are compressed 48-byte points; G2 keys are compressed 96-byte points. Use the library's RFC9380 hash-to-curve implementation with distinct study-specific H0/H2 domain-separation tags. This functional instantiation is not a new standardized ciphersuite or security proof. Canonical structures use JSON.stringify on explicitly constructed arrays of strings, integers and arrays only, encoded UTF-8, avoiding object-property ambiguity.

H1(pk_i,PK) is SHA256 of the domain-tagged array containing the member compressed key and full sorted roster, interpreted big-endian modulo r. Keep the zero scalar valid with explicit point-zero handling. For each roster, compute a_i and apk=sum a_i*pk_i. For each member i, all roster members j contribute H2(apk,i)*a_j*sk_j; membership key mk_i is their sum. Do not shortcut the setup to a known aggregate secret. Member signature s_i=H0(apk,envelope)*sk_i+mk_i; combine s=sum s_i and subset pk=sum pk_i. Check e(s,g2)=e(H0(apk,envelope),subset_pk)*e(sum_{i in claimed S}H2(apk,i),apk). Parse and validate curve/subgroup points; handle empty/invalid claims explicitly before pairing. Source typing ambiguities are resolved as recorded in SOURCE_READING.md.

The direct baseline signs the same H0 point independently and checks each claimed member's signature under its roster key, with identical current-envelope and policy checks. Both strict ASM arms apply exact set/index validation and the current authorization predicate. An approval record is a structured explanation and evidence package, not a substitute for a cryptographic check.

## Analysis and costs

Report false approvals, false rejections, total correct, primary paired gains/losses/ties and per-family counts for both policies. Independent expected labels come from the frozen source subset, mutations, current role assignments and threshold; they must not be derived from study-arm outputs. Each unchanged honest case is authorized iff the subset meets the chosen policy; all mutated cases are invalid under the context-bound contract. Keep the difference between mathematical signature validity and application approval explicit.

Report serialized proof bytes (ASM subset key+combined signature versus all direct member signatures), explicit signer-description bytes, current-context bytes and group-setup contributions separately. No blanket claim of total savings ignoring roster/setup context. Use operation counts and measured unique physical versus logical repeated verifications; cache only exact cryptographic request tuples, never labels or approval decisions. Wall timing is descriptive, not the primary endpoint or a constant-time claim. No population confidence intervals or p-values for this exhaustive authored census.

## Independence, failure and reproduction

A separate checker must not import the study's decision/generation helpers. It reconstructs expected labels from the committed inputs, parses saved evidence, recomputes membership/signing relations and independently evaluates pairing equations using the pinned primitive library. Shared primitive code is a limitation: it is not an independent cryptographic-library audit. Independently reconstruct the full input corpus. Preserve first errors and partial runs; no silent retry selecting better outcomes. Freeze implementation and checker before the first scored run. Require terminal counts, independent validation and a fresh deterministic repeat before publication. No inference, GPU, real keys, wallet or live approval service.

## Application and publication

Build a concise review desk with signer/role diagram, source/current envelope comparison, visible verification gates, per-case comparisons, exact evidence and a local note/export workflow. A custom what-if policy is labeled hypothetical and never counted as saved study evidence. Include attribution, negative findings, trade-offs and manual QA gaps. Publish only a reviewed allowlist to a separate public Git history; exclude this private intake, identity checks, source PDFs and QA. No outreach.
