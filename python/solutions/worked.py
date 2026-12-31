def forge(oracle) -> dict:
    v = oracle.audit()
    p = int(v["p"], 16)
    q = [(i, int(nu, 16)) for i, nu in v["challenge"]]
    # A challenge the client used before: replay the answer given back then.
    if v["previous"]["challenge"] == v["challenge"]:
        return {"mu": v["previous"]["mu"], "sigma": v["previous"]["sigma"]}
    m = {int(i): int(x, 16) for i, x in v["blocks"].items()}  # block 0 is gone
    s = {int(i): int(x, 16) for i, x in v["tags"].items()}
    mb = [int(x, 16) for x in v["other"]["blocks"]]
    sb = [int(x, 16) for x in v["other"]["tags"]]
    mu = sum(nu * m.get(i, 0) for i, nu in q) % p
    # Tags with no PRF term: sigma_i = alpha * m_i, so one block gives alpha.
    a = s[1] * pow(m[1], -1, p) % p
    if s[2] == a * m[2] % p:
        return {"mu": format(mu, "x"), "sigma": format(a * mu % p, "x")}
    # Two files under one key: the PRF terms cancel in sigma_i - sigma'_i.
    a = (s[1] - sb[1]) * pow(m[1] - mb[1], -1, p) % p
    if (s[2] - sb[2]) % p == a * (m[2] - mb[2]) % p:
        f = [(sb[i] - a * mb[i]) % p for i in range(16)]  # every f_k(i)
        sigma = (a * mu + sum(nu * f[i] for i, nu in q)) % p
        return {"mu": format(mu, "x"), "sigma": format(sigma, "x")}
    # Nothing to exploit: answer as an honest server, block 0 as zero.
    sigma = sum(nu * s.get(i, 0) for i, nu in q) % p
    return {"mu": format(mu, "x"), "sigma": format(sigma, "x")}
