# Challenge: pass an audit without the data

The Challenge tab and the Python kit run the same game. You run a storage
server that has lost block 0 of a client's 16-block file — the block and its
tag. The client audits you with the private-verification scheme of Shacham
and Waters, and its challenge always names block 0. Make the client accept.

## Game contract

- **One game.** The page draws 734 random bytes with one
  `crypto.getRandomValues` call, the kit with one `secrets.token_bytes` call,
  laid out as: file A's 16 blocks (15 bytes each, big-endian), file B's 16
  blocks, α_A (16 bytes), k_A (32 bytes), α_B, k_B, then for the previous and
  the current challenge 15 order bytes and four 16-byte weights. An element
  from 16 bytes: top bit cleared, reduced mod p, 0 read as 1.
- **Challenges.** Block 0 and the three of blocks 1–15 with the smallest order
  bytes (ties by index), in ascending order, each with its weight ν.
- **Tags.** σ_i = α·m_i + f_k(i) mod p, p = 2^127 − 1, f_k(i) =
  HMAC-SHA-256(k, i as 4 bytes big-endian) mod p — except where an exercise
  breaks the rule.
- **Exercises.** `no-prf` (tags σ_i = α·m_i), `reused-key` (file B tagged with
  file A's α and k), `replayed-challenge` (the current challenge is the
  previous one), `sw-private` (the scheme as published).
- **The view.** `oracle.audit()` (once, no arguments) returns `p`, `lost` (0),
  `blocks` and `tags` (file A, blocks 1–15, keyed by index as a string),
  `other` (file B, all 16 blocks and tags), `previous` (the previous challenge
  and the μ, σ the server sent back while it still had block 0) and
  `challenge`. Every field element is lowercase hex text.
- **Answer.** `{"mu": hex, "sigma": hex}`, each 1–32 lowercase hex digits
  with value below p. You win when σ = α·μ + Σ ν_i·f_k(i) mod p for the
  current challenge.
- **Fail-closed.** An argument to `audit`, a second call, an answer before the
  audit, a malformed answer (not hex, not below p, extra keys), an exception
  or a time-out (4 seconds per game) stops the batch, and the batch gives no
  success rate.

The page's game and the kit's game were written separately from these rules.
`python/fixtures/cases.json` holds eight games the page drew from fixed bytes;
the kit rebuilds each view from the same bytes and must reach the same answers
and verdicts.

## Predictions derived before implementation

- `no-prf`: σ_1 / m_1 = α. Then any μ with σ = α·μ passes. Success 1.
- `reused-key`: σ_i − σ′_i = α·(m_i − m′_i), so α = (σ_1 − σ′_1)/(m_1 − m′_1);
  then f_k(i) = σ′_i − α·m′_i for every i, and the server computes the right
  σ for any μ. Success 1.
- `replayed-challenge`: the previous answer is still correct. Success 1.
- `sw-private`: fresh α and k per file, fresh challenge. Without m_0 and σ_0
  the right σ is ν_0·σ_0 away from anything the server can compute; a guess is
  right one time in p. Success 0.
- **Worked program** (replay if the challenge repeats; else test the no-PRF
  hypothesis on blocks 1 and 2; else the shared-key hypothesis; else answer
  with block 0 as zero) reaches 1, 1, 1, 0.
- **Control** (answer honestly with block 0 and its tag as zero) reaches
  1, 0, 0, 0: without the PRF term, zero is a consistent block and tag.
- **Starter** (μ = 0, σ = 1) reaches 0 everywhere.

## Negative controls and interpretation

- A broken rule ends the run and is never counted as a loss.
- A win in the first three exercises is a client mistake, not a break of the
  scheme: Shacham and Waters choose a fresh PRF key and α for every file and a
  fresh random challenge for every audit.
- A 0 in `sw-private` is "no forgery found within this budget", not a proof
  of security. Exhibit 04 shows the other way a server without block 0 passes:
  by not being asked about it.

## Further reading

- **Proofs of retrievability.** Juels and Kaliski, “PORs: Proofs of Retrievability for Large Files,” ACM CCS 2007. [doi:10.1145/1315245.1315317](https://doi.org/10.1145/1315245.1315317)
- **Provable data possession.** Ateniese et al., “Provable Data Possession at Untrusted Stores,” ACM CCS 2007. [doi:10.1145/1315245.1315318](https://doi.org/10.1145/1315245.1315318)
- **Robust auditing.** Ateniese et al., “Remote Data Checking Using Provable Data Possession,” ACM TISSEC 2011. [doi:10.1145/1952982.1952994](https://doi.org/10.1145/1952982.1952994)
- **Theory and implementation.** Bowers, Juels and Oprea, “Proofs of Retrievability: Theory and Implementation,” ACM CCSW 2009. [doi:10.1145/1655008.1655015](https://doi.org/10.1145/1655008.1655015)
- **The scheme.** Shacham and Waters, “Compact Proofs of Retrievability,” Journal of Cryptology, 2013. [doi:10.1007/s00145-012-9129-2](https://doi.org/10.1007/s00145-012-9129-2)
