def forge(oracle) -> dict:
    # You are the server, and you have lost block 0 and its tag.
    v = oracle.audit()
    # v["p"]: the prime p = 2^127 - 1, as hex. Every value below is hex text.
    # v["challenge"]: [[i, nu], ...]: the blocks the client asks about; block 0 is always one.
    # v["blocks"][str(i)], v["tags"][str(i)]: m_i and sigma_i of this file, for i = 1 to 15.
    # v["other"]["blocks"][i], v["other"]["tags"][i]: a second file from the same client.
    # v["previous"]: the last audit's challenge and the mu, sigma you sent back then.
    # The client accepts when sigma == alpha * mu + sum(nu_i * f_k(i)) mod p.
    # TODO: answer the challenge. This placeholder is always rejected.
    return {"mu": "0", "sigma": "1"}
