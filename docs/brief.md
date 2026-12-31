# Build brief — crypto-lab-storage-audit

Written 23 November 2026; revised the same day after an external review (corrections are built into the text). Paste this whole file to the coding agent, or save it as `brief.md` in the new
repo. It is self-contained apart from `_MASTER-TEMPLATE.md`, which must be in the repo root (or
readable at `audits/_MASTER-TEMPLATE.md` in the crypto-lab catalog repo).

> **STATUS: READY — build after the PRE-FLIGHT checks and the items marked "confirm".**

**Where this lab came from.** The owner's Master Catalog (Google Sheet "00 - Master Catalog - All
Crypto Papers") was matched against all 264 Crypto Lab labs on 23 November 2026. 83 papers in the
owner's library matched no existing lab well and were grouped automatically under
"Proposed: Storage Audit" (see the catalog's **Proposed New Labs** tab and the packet file
"CL packets - Proposed new labs"). That grouping is loose. Build from the canonical sources below,
not from the whole group.

**Using the owner's papers.** The sources below are in the Master Catalog with Paper IDs, DOIs and
Google Drive links; your session has Drive access — read them there to fill gaps and to confirm
every fact this brief tells you to confirm. Some copies are paywalled or institution-licensed:
use what you learn from them, cite them by title and DOI, quote at most a sentence where exact
wording matters, and never copy text, figures, tables or the PDFs themselves into the repo or the
README. Figures and tables from the papers may be recreated from the underlying concepts and the
lab's own computed data, in the lab's own design. Do not trace or replicate a paper's figure
layout, labels, or styling. Sources marked "not in the library" must be obtained from the
publisher; if you cannot reach one, say so in your report and do not reconstruct its content from
memory.

---

## KICKOFF (read this first)

Build a new Crypto Lab browser demo (Vite + TypeScript, static site, no backend) in the
repository **`crypto-lab-storage-audit`**.

Read `_MASTER-TEMPLATE.md` in full and treat it as the BINDING spec for build, teaching, look,
accessibility, README and deploy. If `audits/kickoff.md` has been given to you, it governs how you
work inside this repo. This brief supplies only the demo-specific facts and the acceptance checks.
Where the template and this brief disagree on build/teach/look/a11y, the template wins. Where this
brief states cryptographic facts, check them against the cited primary source and by computation;
if you find one wrong, do not silently deviate: write "Brief said X; that is wrong because Y
(source or computation)" in your report and build the correct thing.

Build to every standard in the template, in its order: §1 Build, §3 Look, §2 Teach,
§4 Accessibility (including §4.1a setup rules, §4.1b claims suite, §4.1c mutation discipline run
from a script, §4.1d negative claim, §4.1e zero-test guard), §5 README, §6 Deploy with §6.1 and §6.2.

Hard rules (from the template; repeated because they are the ones that get broken): real
computation only, never a canned or simulated verdict; honest scoping in the page and the README;
do NOT weaken a gate to get a green run; if something cannot pass honestly, leave it failing and
say so. Do not touch the shared catalog files. Copy the top bar from an existing lab. Copy the
accessibility gate and `claims.spec.ts` shape from `crypto-lab-schnorr-forge` and rewrite every
lab-specific passage. Tests are written from the expected outcomes in this brief and the cited
sources, never from your own implementation's output; a mutation must break the mechanism behind a
verdict, not the flag that displays it.

When done, report: one-line summary with the test count; the mutation ledger (each mutation,
killed or not); every "confirm" item below with what the source actually says; confirmation that
grouping / auto-merge / PR gate / workflow_dispatch are all present; and the card metadata listed
at the end of this brief.

---

## BATCH-WIDE REQUIREMENTS (apply to every lab in this batch)

1. **Claim-to-evidence table** in the README and in a `claims.md`: claim | execution mode (computed / simulated model / text only) | evidence (test name) | source (section/page) | interpretation limit.
2. **Split the tests:** deterministic correctness; source KATs; property tests; statistical demonstrations. Only the first three gate CI. Statistical results are displayed with N and a 95% confidence interval and never used as flaky pass/fail cut-offs.
3. **Randomness:** the UI uses `crypto.getRandomValues`; tests inject a deterministic seeded RNG through an interface. Test seeding must never leak into the shipped default (a test asserts the default RNG is the cryptographic one).
4. **Exact encodings:** state the byte encoding of every hash/HMAC input, transcript, group element, integer and domain-separation label, in the code comments and the README.
5. **Independent oracle:** every "brief author's computation" is reproduced by a concrete independent route — a published vector, a second algorithm, an algebraic invariant, or a separately written reference in the test — and is never the only oracle.
6. **Boundaries:** subgroup/on-curve checks, canonical encodings, strict parsing and domain-separated transcript hashes wherever group elements, signatures or ciphertexts cross a module boundary.
7. **Threat-model line on every attack exhibit:** attacker inputs, oracle access, trusted components, success event, and what the exhibit does not establish.
8. **Units:** report trials, queries, samples and operations as separate, named quantities.
9. **No stochastic ordering assertions** ("A must be lower than B") unless a theorem guarantees them; use fixed fixtures or estimates with uncertainty.
10. **Wording:** never "secure" from a browser trial. Use "passed this check", "observed in this experiment", or "no distinguisher found within this budget". A timeout is "not completed within the budget".
11. **Figures:** may be recreated from the papers' concepts and the lab's own computed data, in the lab's own design; never trace a paper's layout, labels or styling.

---

## NEW DEMO BRIEF

- Repo name:         crypto-lab-storage-audit
- Short name (H1):   Storage Audit
- Subtitle:          Proofs of retrievability · Shacham–Waters private scheme · spot checking
- One-liner:         Browser-based cloud storage auditing — the Shacham–Waters private-key proof of retrievability side by side with naive spot checks, with a file split into blocks, homomorphic tags computed, a server that silently drops data, and the audit that catches it with one short response
- Concept to teach:  You can check that a server still stores your whole file without downloading it: tag each block with a linear MAC, then ask for a random linear combination. One short answer proves the server could have produced the blocks — and the probability of catching a cheating server is a number you can compute.
- Primitives/spec:   H. Shacham, B. Waters, "Compact Proofs of Retrievability", ASIACRYPT 2008 / J. Cryptology 2013 (library EP2008-0073) — the private-key scheme with a PRF. G. Ateniese et al., "Provable Data Possession at Untrusted Stores", CCS 2007 (EP2007-0202) — sampling argument.
- Accent (--accent): #d5e495   (assigned centrally for this batch of 25 to differ from every accent recorded in the crypto-lab corpus on 23 November 2026; confirm against the live catalog and neighbouring cards)
- Favicon emoji:     🗄️
- In scope:          see SCOPE below
- Non-goals:         see SCOPE below

GitHub "About" line: use the one-liner above.

---

## PRE-FLIGHT (verify, do not assume)

1. Confirm the repository name is free under `systemslibrarian` and no catalog card is titled
   "Storage Audit".
2. In the catalog repo, search `CATALOG.md`, `corpus/labs.jsonl` and the lab READMEs for
   `proof of retrievability`, `provable data possession`, `storage audit`, `PoR`, `PDP`. If an existing lab already teaches this lab's core
   mechanism, STOP and report which lab and which panel — do not build a duplicate.
3. Labs the brief author expects to be neighbours (link the ones that exist under Related Demos,
   and do not re-teach what they already teach):
   - Merkle Proofs (`crypto-lab-merkle-proofs`)
   - Merkle Vault (`crypto-lab-merkle-vault`)
   - Dedup Vault (`crypto-lab-dedup-vault`)
   - Key Lifecycle (`crypto-lab-key-lifecycle`)
4. Playwright port: ask the catalog tool (`node tools/port-sync.js` in the catalog repo). If you
   cannot reach the catalog repo, stop and ask the owner for a port. Never 4173.

---

## SOURCES AND WHAT EACH IS FOR

In the owner's Master Catalog (rows marked "intake (new)" were supplied on 23 November 2026 and sit in the Drive folder "04 - Upload New Papers Here" until catalogued):

| Paper ID | Title | Year | Venue | DOI | Copy |
|---|---|---|---|---|---|
| EP2007-0202 | Provable Data Possession at Untrusted Stores | 2007 | Proceedings of the 14th ACM conference on Computer and communications security | 10.1145/1315245.1315318 | [Drive](https://drive.google.com/file/d/1usxikhMcvYPvSukpqNT7tEOiSstJK8g_/view?usp=drivesdk) |
| EP2008-0073 | Compact Proofs of Retrievability | 2008 | Journal of Cryptology | 10.1007/s00145-012-9129-2 | [Drive](https://drive.google.com/file/d/1wHyhxrhxVXnM2DEV_ltBrLHV_n-NicDG/view?usp=drivesdk) |
| EP2008-0175 | Proofs of Retrievability: Theory and Implementation | 2008 | — | — | [Drive](https://drive.google.com/file/d/1ygNT09eBZFdtaUQ6MqvTGP5cyqDX5gti/view?usp=drivesdk) |
| CL10277 | Remote data checking using provable data possession | 2011 | ACM Transactions on Information and System Security | 10.1145/1952982.1952994 | [Drive](https://drive.google.com/file/d/1__D43v0PWSaLFlQ609GbUVpnVizTBdxL/view) |

Not in the library (obtain from the publisher; cite by title, authors, venue, year):
- none named

---

## FACTS (write tests from these, not from your code)

1. **Private-key PoR (Shacham–Waters):** blocks m_i ∈ Z_p; secret α ∈ Z_p and PRF key k; tags σ_i = α·m_i + f_k(i) mod p. Challenge: set Q of (i, ν_i). Response: μ = Σ ν_i m_i, σ = Σ ν_i σ_i. Verify σ = α·μ + Σ ν_i f_k(i). (Confirm against EP2008-0073 §3.)
1a. **Erasure coding is required, not optional.** A proof of retrievability includes encoding the file so that any sufficiently large fraction of blocks lets the client rebuild it, plus an extractor argument. The lab erasure-codes the file with a systematic Reed–Solomon code over Z_p before tagging (rate stated on the page) and shows reconstruction from a surviving subset. Without this step the lab would only be a possession/integrity audit and must be titled as such.
2. **Sampling (Ateniese et al.):** with n blocks, d corrupted, and c distinct blocks challenged uniformly without replacement, P(detect) = 1 − C(n − d, c)/C(n, c) exactly; 1 − (1 − d/n)^c is an approximation (with replacement). Show both, labelled.
3. **What one audit shows.** One accepted response covers the sampled linear combination. Retrievability is a property argued via an extractor over repeated successful responses, not concluded from one browser run.
4. **Client state.** The client keeps α, the PRF key k, the block count n, the field parameters, the file identifier/tag, and the encoding parameters (rate, evaluation points).

---

## SCOPE

In scope, as exhibits in this order:

1. **The problem.** Plain intro.
2. **Encode and tag.** File → Reed–Solomon erasure code → blocks → tags; the client keeps the state listed in FACTS 4.
3. **An honest audit.** Challenge, response, verify — every value shown.
4. **A cheating server.** Drop or alter a fraction of blocks; audits with c challenged blocks; detection rate measured over many audits beside the formula.
5. **Why not just hash?** A per-block MAC needs all challenged blocks back; the homomorphic tag needs one μ and one σ.
6. **Reconstruction.** Drop a fraction of blocks below the code's threshold; rebuild the file from the rest; above the threshold, show reconstruction failing — this is what "retrievable" means.
7. **What is not covered.** Public verifiability (BLS version named), dynamic updates — one panel.

Non-goals (say so on the page and in the README): public verifiability, dynamic PDP, real cloud APIs.

---

## SECURITY / CORRECTNESS INVARIANTS

1. f_k is HMAC-SHA-256 via WebCrypto reduced mod p; p = 2^127 − 1.
2. The server module never sees α or k (module boundary, tested).
3. Detection rates are measured with N shown; the formula is computed separately and both are displayed.

If an invariant conflicts with a feature, the invariant wins.

---

## ARCHITECTURE

`por/params.ts`, `por/tag.ts`, `por/audit.ts`, `server/sim.ts` (honest/dropping/altering), `stats/trials.ts`. Pure modules with no DOM under `src/`, UI under `src/ui/`, long runs in a cancellable
worker with a time budget ("not finished within the budget" is never reported as a result).

---

## UI AND VISUAL SEMANTICS

Follow §3. Block strip with dropped blocks marked by glyph + label; audit transcript as a table; detection-rate plot with table equivalent. State is never carried by colour alone (icon + text + colour); layout stacks
below 640px; plain-language "what is this / why it matters" intro before any number or hex.

---

## EDGE CASES (each fails closed and teaches via its message)

- Challenge size 0: refused.
- Challenge index out of range: refused before sending.
- Server returns μ, σ outside Z_p: rejected as malformed (fail closed).
- All blocks dropped: audit fails; page says data is gone.

---

## EXTENSION SEAMS (shape now, do not build)

`Verifier` interface for the BLS public-key variant. Mark each with `// [extension] point` and name it on the page as "not built here".

---

## ACCEPTANCE CHECKS — expected outcomes, derived independently of any implementation

Values marked "brief author's computation" were computed in Python from the definitions stated
here; reproduce them with your own code. Any value labelled "confirm" must be checked against the
named source before it becomes a test.

Brief author's computation (Python), this lab's exact conventions: p = 2^127 − 1; α = SHA-256("alpha") as big-endian integer mod p = 0x75bee643bd33f91779b44631ab5812d3; f_k(i) = HMAC-SHA256(key = ASCII "storage-audit-prf-key", msg = uint32 big-endian i) as integer mod p; m_i = first 15 bytes of SHA-256("block" ‖ decimal i), i = 0…7.
**A.** m_0 = 0x3da2892d37823d9298e1d5011d7dcf; σ_0 = 0x20e95a8834625d2115045c222a45b27e.
**B.** Challenge {(1, 3), (4, 7), (6, 11)} (index, ν): μ = 0x8f1e557731a74dcd68d9d7590e6319a, σ = 0x2a4d0e80942bb2dd7c44f4c0381616fb; verification holds.
**C.** Altering any one challenged block by +1 makes verification fail; altering an unchallenged block does not (and the page says so).
**D. Detection probability (brief author's computation):** n = 1,000, d = 10, c = 300: exact 1 − C(990,300)/C(1000,300) = 0.97230 (approximation 1 − 0.99^300 = 0.95096). n = 1,000, d = 1, c = 10: exactly 0.01. A seeded simulation is displayed with N and a 95% interval; CI gates on the exact formula, not on the simulation.
**D3. Hit, rejection, and the wire (added after the outside review of 2026-12-31; docs/review-2026-12-31.md).** The D values are *hit* probabilities — the challenge names a bad block. Rejection is a separate statement: for the altering server, h challenged bad blocks are accepted exactly when their weights sum to 0 mod p, probability a_h = ((p − 1)^(h−1) + (−1)^h)/(p(p − 1)^(h−1)) for uniform non-zero weights (q = 7: 0, 1/6, 5/36, 31/216 for h = 1…4, by brute force); so rejection = hit − ε with 0 ≤ ε ≤ P(h ≥ 2)/(p − 1). For n = 1,000, d = 10, c = 300: P(h = 1) = 0.120277100031, P(h ≥ 2) = 0.852019074595, ε ≤ 5.0077 × 10⁻³⁹ (exact rationals, separate Python script). Fixture: two altered blocks challenged with weights ν and p − ν verify; the same challenge with a random second weight does not. Sizes: one μ and one σ are 32 bytes of payload and 84 bytes as this lab's JSON ({"mu":"<32 hex>","sigma":"<32 hex>"}); a challenge is 20c bytes of payload (4-byte index, 16-byte weight) and Σ(46 + digits(i)) + c + 1 bytes as JSON; the per-block MAC scheme's challenge is 4c bytes.
**D2. Erasure coding:** with rate 1/2, the file is rebuilt from any half of the coded blocks (deterministic fixture: drop a named set); with more than half missing, rebuild fails and says so.
**E. Mutations:** (1) tag omits f_k(i); (2) verifier uses Σ f_k(i) without ν_i; (3) σ computed mod a different prime; (4) challenge indices sampled with a fixed seed visible to the server; (5) "pass" shown without the equality check.
**F. Fail-closed named tests:** each EDGE CASE; invariant 2.

---

## NEGATIVE CLAIM (§4.1d)

Claim, scoped to the construction on the page: **"Passing this audit means the challenged blocks were available now. It does not mean the file is still there tomorrow, nor that unchallenged blocks survive — a server that drops a small fraction passes most audits."**

Evidence fixture: Exhibit 4 with 1 dropped block in 1,000 and c = 10: the audit passes (green verification), the dropped block is marked, and `AUDIT PASSED — AND A BLOCK IS MISSING` with the negative claim.

The three §4.1d assertions go in `e2e/claims.spec.ts`. Bite tests: delete the negative-claim text
and assertion 3 must fail; break a check inside the fixture and assertion 2 must fail.

---

## README NOTES

Follow §5. "What It Is" names the exact primitives, the security model, what is real vs modelled,
and "not production software — a teaching demo". "When to Use It" includes at least one "do NOT".
"What Can Go Wrong" is the concept line. "Real-World Usage": only what a cited primary source
states, with dates. "Build & Verify": test count, the KATs above, the mutation ledger summary, and
the a11y gate. Credit papers by title, authors and DOI, linking publisher pages, never PDF copies.
Cite both papers; Build & Verify lists checks A–D.

---

## CARD METADATA TO REPORT BACK (for the catalog session; do not edit the catalog yourself)

Title: Storage Audit. Subtitle as above. Suggested category: PROTOCOLS or PRIVACY (check CATEGORIES). Suggested level:
intermediate. Chips: only what the source actually implements. Accent #d5e495. After the
lab is live, the catalog session should rerun the Master Catalog lab match so the "Proposed:
Storage Audit" papers move to this lab.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
