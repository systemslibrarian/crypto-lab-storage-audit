# Claims and their evidence — Storage Audit

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| Z_p with p = 2^127 − 1; strict parsing of field elements | computed | unit `p = 2^127 − 1; inverses; strict parsing…` | brief invariant 1 | — |
| f_k(i) = HMAC-SHA-256(k, uint32be(i)) mod p, on WebCrypto, equals node:crypto | computed (WebCrypto) | unit `f_k(i) is HMAC-SHA-256…` | brief invariant 1 | HMAC as a PRF is an assumption |
| KAT A: m_0 and σ_0 | computed | unit `KAT A…`; claims `the brief’s fixed audit: KAT A and B…`; Python `test_brief_kat_a_and_b` | brief check A; SW §3.2 | — |
| KAT B: μ, σ for {(1,3),(4,7),(6,11)}; verification holds | computed | unit `KAT B…`; claims `the brief’s fixed audit…` | brief check B; SW §1.1 | — |
| C: a challenged altered block fails; an unchallenged one passes, and the page says so | computed | unit `check C…`; claims `check C…` | brief check C | One audit covers the challenged blocks only |
| Encoding: data blocks, Reed–Solomon parity and every tag re-derive outside the page | computed | unit `parity agrees with an independent Vandermonde solve…`; claims `encode and tag…` | SW §3.2; Ateniese et al. 2011 §4 | Rate 1/2, one sector per block |
| D2: any half of a rate-1/2 file rebuilds it; one fewer fails | computed | unit `D2…`; claims `reconstruction…` | Ateniese et al. 2011; BJO 2009 | Blocks are fetched directly, not extracted from audits |
| D: exact hit probability 0.97230 / approximation 0.95096 / exactly 0.01; bounds bracket the exact value | computed | unit `D: n = 1,000…`, `Ateniese et al.: with 1% of 10,000…`; claims `a cheating server…` | Ateniese et al. 2007 §5.1 | A hit — the challenge names a bad block — is not the same event as a rejection (next rows) |
| Rejection probability for the lab's two servers = hit − ε, 0 ≤ ε ≤ P(two or more hits)/(p − 1); a_h, the chance h uniform non-zero weights sum to 0, is ((p − 1)^(h−1) + (−1)^h)/(p(p − 1)^(h−1)) ≤ 1/(p − 1); one hit is always rejected (review S1) | computed | unit `S1 a_h…` (brute force for q = 5, 7, 11), `S1 rejection = hit − ε…` (separate Python script), `S1 one hit is always rejected…`; claims `a cheating server…` (ε bound recomputed with BigInt binomials) | SW Theorem 4.1 (accept only correct responses, except with negligible probability) and Theorem 4.3 (the 1/#B term of ω) | For these two fixed server strategies; the dropping server also needs f_k(i) ≠ 0 for each dropped block |
| Two bad blocks can cancel: two altered blocks challenged with ν and p − ν verify, every check green; with a random second weight they are rejected; the same for two dropped blocks with ν_b = −ν_a·f_k(a)/f_k(b) (review S1) | computed | unit `S1 cancellation, altering server…`, `S1 cancellation, dropping server…`; claims `two bad blocks that cancel (review S1)…` | SW §3.2 (linearity of the check) | The challenge is built on purpose; random weights do this with probability ≤ 1/(p − 1) |
| In the seeded unit run and in each claims run, every miss passed and every hit was rejected | computed (seeded in CI; random on the page) | unit `property: in every audit of a seeded run, a miss was accepted and a hit was rejected…`; claims `a cheating server: in the run every miss passed and every hit was rejected…` | — | An observation of those runs, not a theorem (previous rows) |
| Measured hit rate and rejection rate, counted apart, with N and a 95% Wilson interval on the rejection rate; hits the verifier accepted and misses it rejected, counted | simulated model (real audits, random draws) | displayed only; claims recompute every count, rate and interval from the published records | — | Statistical demonstration: never a CI gate |
| Fail-closed: challenge size 0; index out of range (nothing sent); μ or σ outside Z_p; all blocks dropped | computed | unit `FAIL-CLOSED: …` (four tests); claims `FAIL-CLOSED: challenge size 0…` | brief EDGE CASES; SW §3.2 | — |
| Invariant 2: the server module never sees α or k | computed (static + dynamic) | unit `invariant 2: the server module never sees α or the PRF key` | brief invariant 2 | Module boundary in one page, not a process boundary |
| Default randomness is crypto.getRandomValues | computed | unit `the default challenge source is crypto.getRandomValues…`, `the shipped default RNG is crypto.getRandomValues` | batch requirement 3 | — |
| Homomorphic reply is 32 bytes of payload at every c (two 16-byte field elements) and 84 bytes as the JSON this page sends; per-block MAC reply is c × 47 bytes of payload and 120c + Σ digits(i) + c + 1 bytes as JSON; the challenge is 20c bytes of payload for Shacham–Waters and 4c for per-block MACs (review S2) | computed | claims `why not just hash…` (every size counted by hand from the JSON shapes) | SW §1 (the private scheme's short response comes with a longer query); JK §1 | Bandwidth only, without HTTP/TLS framing; server work is the same; this page sends the challenge as an explicit list |
| p = 2^127 − 1 sizes blocks, tags and weights and bounds weight cancellation; it is not a security level for the construction. The paper's file tag t = n ‖ Enc(k ‖ α) ‖ MAC(n ‖ Enc(k ‖ α)) is replaced by page memory, which removes a protocol step and changes nothing in the audit equation (review S3) | stated, visible | claims `what is not covered…` | SW §3.2 | No overall security level is claimed |
| Extraction threshold ω for n = 1,000, ρ = 1/2 | computed (formula) | claims `what is not covered: the extraction threshold ω…` | SW Theorem 4.3 | No extractor is run |
| Challenge: the worked program wins 1, 1, 1, 0; the control 1, 0, 0, 0; the starter 0 | computed | unit `the worked program wins exactly as predicted…`, fixtures; Python `test_shared_browser_python_fixtures`, `test_worked_program_control_and_starter_win_exactly_as_predicted`; claims `the worked Python program wins exactly as predicted…` | SW §3.2 | 16 blocks, challenges of 4 |
| Negative claim | computed | claims `the negative claim: one dropped block in 1,000 passes a ten-block audit with every check green, and the limitation is on screen` | Ateniese et al. 2007 §5.1 | See below |

## Negative claim

> Passing this audit means the challenged blocks were available now. It does not mean the file is still there tomorrow, nor that unchallenged blocks survive — a server that drops a small fraction passes most audits.

Fixture: exhibit 04, “One dropped block in 1,000, ten blocks challenged”. The server has lost one block and its tag; the client runs one real audit of 10 random blocks. The challenge is well formed ✓, the response parses ✓, σ = α·μ + Σ ν_i·f_k(i) ✓ — **AUDIT PASSED — AND A BLOCK IS MISSING**. The claims suite re-derives the response from the published blocks with the dropped one removed, re-verifies it with node:crypto's HMAC, and confirms the dropped block was not challenged. This state occurs in exactly 99% of audits (1 − C(999, 10)/C(1000, 10) = 0.01 is the chance of detection).

The construction has no failure code to raise here: the audit is working as designed. The defence is outside one audit — repeated audits, and the erasure code that makes a small loss recoverable (exhibit 06).

## Mutations

`scripts/mutate.mjs`: 22 of 22 killed (`mutations/observed.json`). `mutations/check-student-challenge.mjs`: 14 of 14 killed (`docs/evidence/student-challenge-mutations.json`).
