# Roster Room

Inspect who signed a release, what changed, and whether the current approval policy is satisfied.

A functional study and application related to Dan Boneh, Manu Drijvers and Gregory Neven, *Compact Multi-Signatures for Smaller Blockchains* (ASIACRYPT 2018), section 4.2. The paper supplies the accountable-subgroup construction and explicitly requires an authorized subset; this project adds an inspectable approval-context workflow and a bounded comparison, not a new cryptographic construction.

**[Open the approval desk](https://harsh23kashyap.github.io/roster-room/)** · [Findings](FINDINGS.md) · [Protocol](PROTOCOL.md) · [Source reading](SOURCE_READING.md)

Across 1,248 authored cases under each of two policies, strict individual signatures, stateless ASM and the review record agree on every decision: zero paired gains or losses. A subgroup proof costs 144 bytes in this instantiation, versus 48 bytes per individual signature: it is larger for one or two signers, equal at three and smaller above three. Setup, signer description, roster and context are separate costs. Read [FINDINGS.md](FINDINGS.md) for all outcomes and the deliberately nonconforming cache/equation-only diagnostic arms.

The application replays every saved case with signer inspection, original/current context, finite verification steps, strong-control comparisons, clearly hypothetical policies, browser-local notes and exact evidence export. It does not run cryptography in the browser or submit notes. Case URLs preserve selection. No real credentials, wallet, assets or live approval service are connected. Deterministic public test keys must never be used for real approvals.

## Repository guide

- `site/`: the public approval desk, saved cases and self-hosted fonts.
- `first-run/`: original recorded outcomes and validation receipts.
- `SCIENCE_SEAL.json`: hashes of the protected scientific files.
- `WEBSITE_RELEASE.json`: hashes of the published website files.

## Reproduce

Node 24, Python 3 standard library. Dependencies are pinned; run `npm ci --ignore-scripts`. `python verify_release.py` checks the complete website and 18 scientific seals. `node freeze_inputs.mjs ci-inputs.json` independently regenerates the committed input bytes; compare `ci-inputs.json` with `inputs.json`. `node run_study.mjs ci-fresh` computes all cases and refuses an existing output directory. `node independent_check.mjs ci-fresh` reconstructs inputs, setup contributions, membership/signature bytes, pairing equations and decisions. `python compare_repeat.py first-run ci-fresh` compares all four scientific output files byte for byte. Descriptive elapsed time is separate.

The checker imports no study/generator/policy helpers and uses separate pairing products rather than the runner's pairingBatch. Both use the same pinned primitive library: this is not a second-library security audit. See [PROTOCOL.md](PROTOCOL.md), [IMPLEMENTATION_NOTES.md](IMPLEMENTATION_NOTES.md), [REPRODUCTION.json](REPRODUCTION.json) and [SOURCE_READING.md](SOURCE_READING.md).

`python build_site_data.py` projects validated saved evidence into browser chunks. `python verify_site_data.py` reads back all 1,248 projections. `python build_page.py` assembles the checked-in page parts. Serve `site/` with a static HTTP server. No source PDFs, private contact checks or local QA are included.

## Boundaries

This is an exhaustive authored functional census, not field approvals, a security proof, an audited constant-time implementation, or a latency benchmark. Browser checks exercised core desktop/phone workflows, source/style rollback, actual exports, enlarged-text fit and evidence failure/retry. Spoken screen-reader use, OS reduced-motion emulation, exhaustive SVG/editor contrast and all formatting controls remain unverified. Snapshot downloads are static with inactive controls and load fonts from the original site.

Fonts retain their OFL notices under `site/fonts/`. The executable study uses MIT-licensed @noble/curves 2.5.0 installed from its pinned package lock. The library's audit status does not audit this application.
