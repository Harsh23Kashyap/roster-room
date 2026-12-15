# Source reading: compact multisignatures

Primary work: Dan Boneh, Manu Drijvers and Gregory Neven, *Compact Multi-Signatures for Smaller Blockchains*, ASIACRYPT 2018. This intake uses the 33-page mirror linked at https://opencryptology.org/2018/483; the original ePrint PDF returned HTTP 403. Acquisition bytes and SHA-256 are in sources/acquisition.json. The mirror was not byte-compared to the inaccessible original.

## Coverage

All 1,725 LF-delimited pdftotext -layout lines were read sequentially in ranges 1–260, 261–540, 541–850, 851–1140, 1141–1430 and 1431–1725. Includes introduction, definitions, all constructions and proofs, references, and Appendix A proofs. Native Chrome PDF review inspected Table 1 on page 6, the ASM framing on page 15, and the group-setup/signing/verification/correctness equations on page 17. No claim that every rendered page was visually inspected. The short 2018 BLS note was separately read through its bibliography.

## What the paper establishes

MSP weights each signer key using a hash of that key and the complete signer set. This protects against the plain aggregation rogue-key example without requiring a proof of possession. AMSP includes the aggregate key in each signed message before aggregating across different messages. Neither is a new technique in this project.

Section 4 ASM fixes a full roster, generates group-specific membership keys, then lets any subset provide a compact signature. Its verifier receives the subset explicitly and additionally requires that the subset is authorized. The construction therefore supports an application access structure; the cryptographic equation alone is not an application's approval decision. The paper already explains thresholds and arbitrary access structures. Reimplementing that condition is not a new research contribution.

Group setup has every roster member contribute to every membership key; this one-time communication and computation cannot be omitted when reporting cost. The subset public key is unweighted, while the full roster aggregate key is weighted. The member signature combines the message signature and its membership key. The verification equation involves three pairing terms, not an ordinary single BLS verify. A changed roster requires a new group setup. The signer-index convention must be fixed canonically.

Section 6 gives PoP alternatives and includes an extra roster hash in ASM-pop's aggregate key. This study must not present roster binding or PoP as a newly invented defense. Section 5's three-round Schnorr construction and its proof are read but are outside the planned executable scope. The historical Bitcoin comparison is not a statement about present Bitcoin deployment.

## Implementation ambiguities and limits

Some printed group labels conflict with the displayed algorithms: section 3.1 states H0 maps to G2 while signing and verification use signatures in G1; the group-setup membership equality on page 17 reverses pairing argument types. Implement from the consistently typed signing and verification equations: signatures and hash-to-curve in G1, public keys in G2, pairing e(G1,G2). Record these choices before scoring; do not claim a cryptanalytic flaw.

The eventual implementation is a functional BLS12-381 instantiation with documented encoding, sorting, domains and hash-to-curve choices, not an audited cryptographic library or new security proof. Deterministic public test scalars must never be used for live credentials. No wallet, transaction, assets or real approval service will be connected.
