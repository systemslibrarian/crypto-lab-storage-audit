# Storage Audit

**Proofs of retrievability · Shacham–Waters private scheme · spot checking**

Browser-based cloud storage auditing — the Shacham–Waters private-key proof of retrievability side by side with naive spot checks, with a file split into blocks, homomorphic tags computed, a server that silently drops data, and the audit that catches it with one short response

## What It Is

You hand a file to a storage server and delete your copy. A *proof of retrievability* lets you check, with a short exchange and a small secret, that the server can still give the whole file back. This lab runs the private-verification scheme of Shacham and Waters (*Compact Proofs of Retrievability*, J. Cryptology 2013, §3.2, one sector per block):

- **Erasure code.** The file's bytes are split into 15-byte data blocks (big-endian integers below p) and extended with a systematic Reed–Solomon code over Z_p at rate 1/2: block i is the value at x = i + 1 of the polynomial of degree < k through the k data blocks, so any k of the n = 2k coded blocks rebuild the file.
- **Tags.** A fresh secret α ∈ Z_p and a fresh 32-byte PRF key k per file; σ_i = α·m_i + f_k(i) mod p, with p = 2^127 − 1 and f_k(i) = HMAC-SHA-256(k, i as 4 bytes big-endian) read big-endian and reduced mod p. HMAC runs on WebCrypto.
- **Audit.** The client draws c distinct block indices uniformly without replacement and a weight ν_i ∈ Z_p \ {0} for each, with `crypto.getRandomValues`. The server answers μ = Σ ν_i·m_i and σ = Σ ν_i·σ_i; the client accepts when σ = α·μ + Σ ν_i·f_k(i) mod p. A response that is not two elements of Z_p (1–32 lowercase hex digits, value below p) is rejected as malformed.

**Security model.** The server is the adversary; the client's α and k never leave the client module (the server module is built from blocks and tags only — tested). What is real: the field arithmetic, HMAC-SHA-256, the Reed–Solomon code, the tags, the audits, every verdict. What is simulated: the server (a module in the page), the network and the cloud. The hit and rejection rates in exhibit 04 are measurements of real audits, shown with N and a 95% Wilson interval beside the exact formulas. p = 2^127 − 1 sizes the blocks, tags and weights; it is not a security level for the construction, and none is claimed. **Not production software — a teaching demo.**

## Exhibits

1. **The problem** — plain intro: four ways to check a stored file and what each sends back.
2. **Encode and tag** — type a file; see it split into blocks, Reed–Solomon parity added, every block tagged, one tag recomputed in front of you, and exactly what the client keeps (α, k, n, k, p, rate, evaluation points, file length and id).
3. **An honest audit** — challenge, response, verification, every value shown; switch to the brief's fixed example (8 test blocks, challenge {(1,3),(4,7),(6,11)}); alter one block and see the audit catch it only if it was challenged; three malformed exchanges, each refused.
4. **A cheating server** — a server that drops or alters d of n blocks; N real audits of c blocks each in a background worker with a 30-second budget; the measured hit rate and rejection rate, counted apart, beside the exact hit probability, the rejection probability (the hit probability minus at most P(two or more hits)/(p − 1)), the approximation and Ateniese et al.'s bounds; a chart with a table equivalent; the negative-claim fixture; and two altered blocks whose weights cancel, so an audit that hits both still passes.
5. **Why not just hash?** — the same audit with a MAC per block (every challenged block comes back whole) and with homomorphic tags (one μ and one σ: 32 bytes of payload at every c, 84 bytes as the JSON this page sends) — and the challenge, which grows with c in both: 20 bytes of payload a block for Shacham–Waters, 4 for per-block MACs.
6. **Reconstruction** — lose blocks, alter one, fetch the rest; the client discards any block whose tag fails and rebuilds the file by interpolation — or fails, with fewer than k blocks.
7. **What is not covered** — one audit versus retrievability (Theorem 4.3's ω computed), why the field size is not a security level, the paper's encrypted file tag versus this page's memory, public verifiability (the BLS scheme, named, not built), dynamic updates, non-goals.
8. **Challenge** — `def forge(oracle) -> dict:` in Python: you are a server that lost block 0; pass the client's audit anyway.

## When to Use It

- To see why a short answer can vouch for many blocks: linear tags and one random combination.
- To compute how many blocks an audit must ask for to catch a given loss with a given probability.
- To see why the file is erasure-coded first, and why the PRF term and fresh challenges are not optional.
- **Do NOT** use this code to audit real storage: it is a teaching demo, it keeps secrets in page memory, and the server is simulated.
- **Do NOT** read one passed audit as proof that the whole file is still there (exhibit 04).

## Live Demo

https://systemslibrarian.github.io/crypto-lab-storage-audit/

Encode your own short file, audit it, break a block, run hundreds of audits against a cheating server, rebuild the file from half its blocks, and write a Python server that tries to pass without its data.

## What Can Go Wrong

You can check that a server still stores your whole file without downloading it: tag each block with a linear MAC, then ask for a random linear combination. One short answer proves the server could have produced the blocks — and the probability of catching a cheating server is a number you can compute. What goes wrong is everything outside that sentence: a server that drops a small fraction passes most audits (so the file must be erasure-coded); tags without the PRF term give α away from one block; reusing α and k across files gives away every f_k(i); and a repeated challenge can be answered from memory. And a hit is not quite a rejection: two bad blocks escape when their weights cancel mod p, which fresh random weights do with probability at most 1/(p − 1).

## Real-World Usage

Only what the cited sources state:

- Juels and Kaliski (ACM CCS 2007) define proofs of retrievability for archives and back-up services storing large files.
- Ateniese et al. (ACM CCS 2007) report that with 1% of the blocks deleted, a client challenging 460 blocks detects the server with probability at least 99%, and 300 blocks with at least 95%, independently of the file's size; Ateniese et al. (ACM TISSEC 2011) add Reed–Solomon erasure coding for robustness against small corruptions.
- Bowers, Juels and Oprea (ACM CCSW 2009) describe a framework and a prototype implementation of proofs of retrievability.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-storage-audit/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first; port 4768)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
```

## Build & Verify

- **Unit tests (Vitest): 44 tests in 5 files** — Z_p and strict parsing; the PRF against node:crypto; the brief's KATs and checks; every fail-closed edge (size 0, index out of range before sending, μ or σ outside Z_p, all blocks dropped, a malformed challenge at the server); invariant 2 (the server module never sees α or k); Reed–Solomon by hand and against an independent Vandermonde solve; the detection formula against BigInt binomials and Ateniese et al.'s bounds; a seeded property run in which every miss passed and every hit was rejected (an observation of that run); review S1: two altered and two dropped blocks whose weights cancel and verify, one hit that never does, a_h against brute force, and the gap between hit and rejection against a separate Python computation; the default randomness; the Challenge game, its fail-closed paths and its shared fixtures; the reading list. Source KATs from the brief, reproduced independently with node:crypto and in Python:
  - **A.** m_0 = 0x3da2892d37823d9298e1d5011d7dcf, σ_0 = 0x20e95a8834625d2115045c222a45b27e (α = SHA-256("alpha") mod p = 0x75bee643bd33f91779b44631ab5812d3, k = ASCII "storage-audit-prf-key", m_i = first 15 bytes of SHA-256("block" ‖ i)).
  - **B.** Challenge {(1, 3), (4, 7), (6, 11)}: μ = 0x8f1e557731a74dcd68d9d7590e6319a, σ = 0x2a4d0e80942bb2dd7c44f4c0381616fb; verification holds.
  - **C.** Altering any challenged block by +1 fails verification; altering an unchallenged block does not.
  - **D.** n = 1,000, d = 10, c = 300: exact 0.97230 (approximation 0.95096); n = 1,000, d = 1, c = 10: exactly 0.01 — checked against BigInt binomials. **D2.** A rate-1/2 file rebuilt from a named half of its blocks; one block fewer and the rebuild fails.
- **Native Python kit: 15 tests** — passes on Python 3 and Python 3.14: the brief's KAT A and B with `hmac`/`hashlib`; eight games the page drew from fixed bytes, rebuilt here by separate code to the same views, answers and verdicts; the worked program, control and starter at exactly their predicted rates; an oracle that offers `audit` and nothing else in a separate process; caught misuse; answers sent as on the page; async programs; the 4-second limit; the `run_game.py` command.
- **Claims suite (Playwright): 26 tests** — eleven displayed-claim tests that re-derive the page from the evidence each exhibit publishes (data blocks, Reed–Solomon parity by a Vandermonde solve and every tag with node:crypto's HMAC; the brief's KATs on the page; μ and σ recomputed from published blocks; check C; the fail-closed edges; every audit of a cheating server's run with hits and rejections counted apart, its first exchange recomputed, and the displayed rates, Wilson interval, exact hit probability and the rejection gap recomputed with BigInt binomials; two altered blocks whose weights cancel, both exchanges re-derived; the negative-claim fixture; the reply and challenge sizes, payload and JSON, counted by hand, and the per-block MACs; the rebuild by independent interpolation; Theorem 4.3's ω, and the field-size and file-tag notes), the reading section, and fourteen Challenge tests (identity, exact runs 1, 1, 1, 0, fail-closed paths, lifecycle, sharing and accessibility states).
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light.
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build.
- **Mutation ledgers: 44 of 44 killed** — 30 in `scripts/mutate.mjs`, including the brief's five (the tag without f_k(i), Σ f_k(i) without ν_i, σ modulo another prime, challenges from a fixed seed, “pass” without the equality check), plus wrong Lagrange signs, parity off its points, detection computed with replacement, a server that answers for dropped blocks, a rebuild with k − 1 blocks, trusting a block whose tag fails, μ = p parsed, size-0 and out-of-range challenges, a little-endian PRF input, four display mutations, both §4.1d bites, an accessibility bite, and eight from the 2026-12-31 review (a cancelling weight off by one, an altering server whose changes differ by block, a_h with its sign flipped, ε bounded with P(h ≥ 1), P(h = 1) with an extra factor, accepted misses counted as accepted hits, the JSON reply shown as its payload, the challenge counted without weights); and 14 in `mutations/check-student-challenge.mjs` (inverted scorer, the PRF term dropped, the key never shared, the challenge never or always replayed, block 0 left in the view, block 0 not challenged, a second audit, arguments accepted, out-of-range and extra-key answers, an answer before the audit, sticky failure, the random source). Evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Size budget:** initial JS 21.8 kB gzip of 35 kB; deferred Challenge chunk 8.0 kB of 9 kB.

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> Passing this audit means the challenged blocks were available now. It does not mean the file is still there tomorrow, nor that unchallenged blocks survive — a server that drops a small fraction passes most audits.

Evidence fixture (exhibit 04): the server has lost 1 block of 1,000; the client audits 10 random blocks. The challenge is well formed ✓, the response parses ✓, σ = α·μ + Σ ν_i·f_k(i) ✓ — **AUDIT PASSED — AND A BLOCK IS MISSING**. This happens in 99 audits out of 100 (exactly 1 − C(999, 10)/C(1000, 10) = 0.99 of them).

## Outside review (2026-12-31)

An outside source review raised three findings: S1 (a hit is not a rejection: “fails exactly when it hits” was wrong for two or more bad blocks), S2 (payload bytes versus serialized bytes, and the challenge upload) and S3 (the file-tag simplification, the field size, test blocks). Each was checked by running code and against Shacham–Waters before anything changed; what was done and why is in [docs/review-2026-12-31.md](docs/review-2026-12-31.md).

## Notes on the brief

The brief is in [docs/brief.md](docs/brief.md); decisions made while building are in [docs/decisions.md](docs/decisions.md); source checks in [docs/accuracy-findings.md](docs/accuracy-findings.md); DOI checks in [docs/doi-verification.json](docs/doi-verification.json).

## Performance

Encoding and tagging a file of up to 180 bytes takes a few milliseconds. Exhibit 04 tags up to 10,000 blocks (one HMAC each) and runs up to 1,000 audits of up to n blocks each in a Web Worker; runs stop after 30 seconds and then report nothing.

## Non-goals

Public verifiability (the BLS scheme of Shacham–Waters §3.3), dynamic provable data possession (updates, insertions, rollback protection), real cloud APIs, the encrypted file tag of §3.2, and multi-sector blocks.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Proofs of retrievability.** Ari Juels and Burton S. Kaliski, “PORs: Proofs of Retrievability for Large Files,” ACM CCS 2007, pp. 584–597. [doi:10.1145/1315245.1315317](https://doi.org/10.1145/1315245.1315317). The problem: Defines a proof of retrievability: a concise proof from an archive that the user can retrieve the whole file, with communication and the user’s storage essentially independent of the file’s length. Why not just hash?: Sentinels — hidden check blocks the verifier asks for — support only as many challenges as were embedded: the cost a scheme pays for not tagging every block.
- **Provable data possession.** Giuseppe Ateniese, Randal Burns, Reza Curtmola, Joseph Herring, Lea Kissner, Zachary Peterson and Dawn Song, “Provable Data Possession at Untrusted Stores,” ACM CCS 2007, pp. 598–609. [doi:10.1145/1315245.1315318](https://doi.org/10.1145/1315245.1315318). The problem: Provable data possession: the client checks that an untrusted server still has its data without retrieving it, by sampling random blocks instead of reading them all. A cheating server: Section 5.1: the probability of catching a server that deleted t of n blocks when c are challenged, its exact product form and its two bounds, and the observation that a fixed c catches a fixed fraction whatever the file’s size.
- **The scheme.** Hovav Shacham and Brent Waters, “Compact Proofs of Retrievability,” Journal of Cryptology 26(3), 2013, pp. 442–483. [doi:10.1007/s00145-012-9129-2](https://doi.org/10.1007/s00145-012-9129-2). Encode and tag: Section 3.2, the private-verification scheme: erasure-code the file, split it into blocks in Z_p, choose a fresh PRF key and α for the file, and tag each block as f_k(i) + α·m_i. This lab uses one sector per block. An honest audit: The challenge is a set of index–weight pairs, the response is one μ and one σ, and the verifier checks σ = α·μ + Σ ν_i·f_k(i). A response that does not parse as elements of Z_p is rejected. Why not just hash?: Homomorphic authenticators aggregate into one value, which is why the private scheme has the shortest response of any proof of retrievability with private verification. Reconstruction: The extractor rebuilds a ρ fraction of the coded blocks from a server that answers enough challenges, and the rate-ρ erasure code rebuilds the file from them. What is not covered: Section 3.3 builds the publicly verifiable scheme from BLS signatures with a pairing; Theorem 4.3 states when extraction succeeds, in terms of the fraction of challenges a server answers correctly. Challenge: The scheme the game attacks: a fresh PRF key and α for each file and fresh random challenges. Each exercise but the last breaks one of those rules.
- **Robust auditing.** Giuseppe Ateniese, Randal Burns, Reza Curtmola, Joseph Herring, Osama Khan, Lea Kissner, Zachary Peterson and Dawn Song, “Remote Data Checking Using Provable Data Possession,” ACM Transactions on Information and System Security 14(1), 2011, pp. 1–34. [doi:10.1145/1952982.1952994](https://doi.org/10.1145/1952982.1952994). Encode and tag: Reed–Solomon codes are maximum distance separable: an (n, k) code recovers from up to n − k erasures. Encoding the file before spot checking is what makes small, undetected losses harmless. Reconstruction: Robust auditing combines spot checking with erasure coding; corrupted blocks are detected and treated as erasures, and the code rebuilds the file from the rest.
- **Theory and implementation.** Kevin D. Bowers, Ari Juels and Alina Oprea, “Proofs of Retrievability: Theory and Implementation,” ACM Cloud Computing Security Workshop (CCSW) 2009, pp. 43–54. [doi:10.1145/1655008.1655015](https://doi.org/10.1145/1655008.1655015). A cheating server: Spot checking only catches a large corruption rate reliably; an outer error-correcting code is what protects the file against a small one. Reconstruction: Block authenticators turn an erasure code into an error-correcting code: a block whose tag fails is thrown away as an erasure, not trusted.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Merkle Tree Proofs](https://systemslibrarian.github.io/crypto-lab-merkle-proofs/)
- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)
- [Dedup Vault](https://systemslibrarian.github.io/crypto-lab-dedup-vault/)
- [Key Lifecycle](https://systemslibrarian.github.io/crypto-lab-key-lifecycle/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. You are a storage server that has lost block 0 of a 16-block file and its tag; the client's challenge always names block 0. Your Python `forge(oracle)` calls `oracle.audit()` once and returns `{"mu": hex, "sigma": hex}`. You win when the client's real verifier accepts.

- **Tags without the PRF (σ = α·m):** one block gives α — success 1.
- **Two files under one key:** the PRF terms cancel between files, giving α and every f_k(i) — success 1.
- **A challenge used twice:** replay the old answer — success 1.
- **Shacham–Waters as published:** success 0 (a guess of σ, one in p).

Download `storage-audit-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
