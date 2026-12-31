# Storage Audit — Python kit

Play a storage server that lost block 0 of a client's file, and try to pass the client's audit anyway, in plain Python.

```bash
python run_game.py starters/server.py --exercise sw-private
python run_game.py solutions/worked.py --exercise reused-key --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def forge(oracle) -> dict:`. It calls `oracle.audit()`
once, with no arguments, and returns `{"mu": hex, "sigma": hex}` — each 1 to 32
lowercase hex digits, a value below p = 2^127 − 1. You win when the client's
verifier accepts: σ = α·μ + Σ ν_i·f_k(i) mod p, for a challenge that always
names block 0, which you no longer have.

As on the page, your program runs in a separate Python process. It receives an
oracle with the method `audit` and nothing else. A second call, an argument, a
malformed answer, an exception or more than 4 seconds ends the whole run.

## Exercises

- `no-prf`: tags are σ_i = α·m_i, with no PRF term.
- `reused-key`: the client tagged a second file with the same α and key.
- `replayed-challenge`: the client asks the same challenge as last time.
- `sw-private`: Shacham–Waters as published.

## Files

- `labkit/game.py` — the game, written separately from the page from the same
  rules: HMAC-SHA-256 PRF, tags, challenges and the verifier.
- `fixtures/cases.json` — eight games the page drew from fixed bytes, with the
  view `audit()` returned and each program's answer and verdict; the tests
  rebuild every view from the same bytes here and must agree.
- `starters/server.py` — a placeholder answer, always rejected.
- `solutions/worked.py` — replay, recover α, or recover α and every f_k(i):
  success 1, 1, 1, 0.
- `solutions/control.py` — answer with block 0 as zero: success 1, 0, 0, 0.
