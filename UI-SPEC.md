# Roster Room: interface contract

Audience: a cryptography researcher inspecting a small, reproducible implementation and an application reviewer checking a release approval. The opening must show the question, actual finding and a useful case without a long report.

## Design system

Native HTML/CSS/JavaScript, no component framework or remote runtime. Custom inline SVG signer map and gate diagram. Fraunces display (licensed self-hosted OFL files) with Libre Franklin body; if acquiring the second font fails, use a licensed existing body font and document the choice. No stock icons, marketing slogans, generic rounded-card grid or decorative research claims.

Warm paper #f5f0e5, deep ink #233d44, secondary parchment #e5ddcc, restrained burgundy #873d49 for changed context, blue-ink #31596b for actions, moss #3d6041 for successful checks. Measure text/control/diagram contrast before accepting these tokens. Dark mode uses warm charcoal and pale paper; no unverified contrast claim. Accent is reserved for primary navigation, selected signer outlines, active verification step and actual result marks.

## Hierarchy and typography

Asymmetric opening: left question/finding/action, right a real selected approval diagram. Fraunces display 56–72px desktop, 40px phone; headings 32/24px, body18px, labels14px. All font sizes multiply --font-scale. Spacing scale4/8/16/24/32/48/64px; diagram coordinates are an explicit exception. Body line height1.6, display1.1. Borders distinguish controls; rounding only for small interactive affordances, not every section.

Three workspaces: Approval desk, Case shelf, Methods & results. The desk contains a signer-role SVG, source/current context comparison and finite step-through verification. A compact comparison includes both strong controls and clearly marked weak diagnostic arms. Case shelf filters/searches the full1,248 saved cases with unambiguous family/roster/subset labels and finite pagination. Methods use ordered disclosures, actual byte-cost figure and family outcomes with downloadable complete evidence.

## Copy and states

Primary action: Inspect an approval. Loading: Checking saved evidence. Failure: The evidence could not be verified. Retry the saved data. Empty search: No matching approvals. Clear filters to see all cases. Notes action: Save review note; clearing is reversible through Undo. Export: Download review JSON. A saved experiment verdict cannot be relabeled by a local what-if policy.

Current context and signing context are separate. Never use a green signature mark as shorthand for overall authorization. Explicit labels: valid signature, authorized subset, changed context, saved study, hypothetical policy. Do not describe a deliberately stale cache as the paper's verifier. Do not claim that identical strict decisions improve cryptographic security.

## Interaction and states to verify

Every workspace: loading, verified populated, data error/checksum mismatch/retry; search empty, one and many results; long case IDs/proof bytes;390pxphone/820pxtablet/1200pxdesktop,200%text, keyboard skip/focus, source links. Notes persist only locally; storage failure visible; actual downloaded evidence checked against saved record. Finite opt-in motion with Stop/Next and prefers-reduced-motion fallback, interrupted on workspace changes, hidden document and offscreen diagram. No autoplay loop.

Include full local presentation editor/source-style modal, formatting toolbar, font scale, theme, preview width and draggable toolbar infrastructure required by the UI skill. Protect all computed evidence and controls from editing. Cancel restores content/styles; exported HTML is a clearly labeled static snapshot with inactive controls. Copy buttons for every preformatted proof block. Print shows all relevant saved content and hides controls/editor. Manual spoken-reader, OS motion and complete SVG contrast checks must be recorded as gaps if not performed.
