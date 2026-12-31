# Accuracy findings

Checked 2026-12-31 against the saved library copies named in `docs/doi-verification.json`.

| # | Claim (brief or page) | Source checked | Finding | Disposition |
|---|---|---|---|---|
| 1 | FACT 1: σ_i = α·m_i + f_k(i); μ = Σ ν_i m_i, σ = Σ ν_i σ_i; verify σ = α·μ + Σ ν_i f_k(i) | Shacham–Waters §1.1 and §3.2 | Confirmed (with s = 1; the paper writes f_k(i) first). §3.2 also rejects a response that fails to parse. | Built as stated; malformed responses fail closed. |
| 2 | FACT 1a: erasure coding is part of the scheme | SW §1.1, §3.2 (“first apply the erasure code”); Ateniese et al. 2011 §4 | Confirmed. SW say Reed–Solomon-derived codes resist adversarial erasure but are slow for large files (their Appendix A discusses faster codes). | Rate-1/2 systematic RS over Z_p, stated on the page. |
| 3 | FACT 2: P(detect) = 1 − C(n − d, c)/C(n, c) exact; 1 − (1 − d/n)^c approximation | Ateniese et al. 2007 §5.1 | Confirmed: §5.1 gives the product form and the bounds 1 − ((n − t)/n)^c ≤ P_X ≤ 1 − ((n − c + 1 − t)/(n − c + 1))^c. The approximation equals the lower bound. | All three shown, labelled. |
| 4 | Ateniese et al.: with t = 1% of n, 460 blocks give P_X ≥ 99% and 300 give ≥ 95% | §5.1 | The figures are sufficient (exact P at n = 10,000: 0.99120 and 0.95317). The exact minimum c is smaller: 448 for 99% and 294 for 95% (computed; unit test pins both). The paper says “at least”, so it is not an error. | No change; the page shows the exact minimum for the current n and d. |
| 5 | Check D values 0.97230, 0.95096, 0.01 | computation | Reproduced in Python and with BigInt binomials. | Pinned in unit and claims tests. |
| 6 | KAT A and B values | computation | Reproduced in Python (independently of the brief's run) and with node:crypto. | Pinned. |
| 7 | FACT 3: retrievability comes from an extractor, not one run | SW Theorem 4.3 / Lemma 4.5 | Confirmed: extraction of a ρ fraction succeeds when ε − ω is positive and non-negligible, ω = 1/#B + (ρn)^l/(n − l + 1)^l. | Exhibit 07 computes ω; no extractor is run. |
| 8 | Public verifiability via BLS | SW §3.3 | Confirmed: tags (H(i)·Π u_j^{m_ij})^α, verified with a pairing. | Named on the page, not built ([extension] point on `Verifier`). |
| 9 | Juels–Kaliski: sentinels support a bounded number of challenges | JK §1 | Confirmed (sentinel scheme; “limited number q of queries” is also how Bowers–Juels–Oprea §2 describe it). | Used in exhibit 05's note. |
| 10 | Bowers–Juels–Oprea: block authenticators turn an erasure code into an error-correcting code | BJO §1.1, §4.1 | Confirmed. | Exhibit 06 discards blocks whose tag fails. |

No finding changes cryptographic logic, pinned vectors or expected verdicts.
