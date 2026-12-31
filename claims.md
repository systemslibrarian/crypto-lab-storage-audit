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
| D: exact 0.97230 / approximation 0.95096 / exactly 0.01; bounds bracket the exact value | computed | unit `D: n = 1,000…`, `Ateniese et al.: with 1% of 10,000…`; claims `a cheating server…` | Ateniese et al. 2007 §5.1 | — |
| Every audit fails exactly when it challenges a bad block | computed (seeded in CI; random on the page) | unit `property: in every audit of a seeded run…`; claims `a cheating server…` | — | — |
| Measured detection rate with N and a 95% Wilson interval | simulated model (real audits, random draws) | displayed only; claims recompute the rate and interval from the published records | — | Statistical demonstration: never a CI gate |
| Fail-closed: challenge size 0; index out of range (nothing sent); μ or σ outside Z_p; all blocks dropped | computed | unit `FAIL-CLOSED: …` (four tests); claims `FAIL-CLOSED: challenge size 0…` | brief EDGE CASES; SW §3.2 | — |
| Invariant 2: the server module never sees α or k | computed (static + dynamic) | unit `invariant 2: the server module never sees α or the PRF key` | brief invariant 2 | Module boundary in one page, not a process boundary |
| Default randomness is crypto.getRandomValues | computed | unit `the default challenge source is crypto.getRandomValues…`, `the shipped default RNG is crypto.getRandomValues` | batch requirement 3 | — |
| Homomorphic reply is 32 bytes at every c; per-block MAC reply is c × 47 bytes | computed | claims `why not just hash…` | SW §1; JK §1 | Bandwidth only; server work is the same |
| Extraction threshold ω for n = 1,000, ρ = 1/2 | computed (formula) | claims `what is not covered: the extraction threshold ω…` | SW Theorem 4.3 | No extractor is run |
| Challenge: the worked program wins 1, 1, 1, 0; the control 1, 0, 0, 0; the starter 0 | computed | unit `the worked program wins exactly as predicted…`, fixtures; Python `test_shared_browser_python_fixtures`, `test_worked_program_control_and_starter_win_exactly_as_predicted`; claims `the worked Python program wins exactly as predicted…` | SW §3.2 | 16 blocks, challenges of 4 |
| Negative claim | computed | claims `the negative claim: one dropped block in 1,000 passes a ten-block audit with every check green, and the limitation is on screen` | Ateniese et al. 2007 §5.1 | See below |

## Negative claim

> Passing this audit means the challenged blocks were available now. It does not mean the file is still there tomorrow, nor that unchallenged blocks survive — a server that drops a small fraction passes most audits.

Fixture: exhibit 04, “One dropped block in 1,000, ten blocks challenged”. The server has lost one block and its tag; the client runs one real audit of 10 random blocks. The challenge is well formed ✓, the response parses ✓, σ = α·μ + Σ ν_i·f_k(i) ✓ — **AUDIT PASSED — AND A BLOCK IS MISSING**. The claims suite re-derives the response from the published blocks with the dropped one removed, re-verifies it with node:crypto's HMAC, and confirms the dropped block was not challenged. This state occurs in exactly 99% of audits (1 − C(999, 10)/C(1000, 10) = 0.01 is the chance of detection).

The construction has no failure code to raise here: the audit is working as designed. The defence is outside one audit — repeated audits, and the erasure code that makes a small loss recoverable (exhibit 06).

## Mutations

`scripts/mutate.mjs` and `mutations/check-student-challenge.mjs`: see the counts in the README's Build & Verify section and the ledgers `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
