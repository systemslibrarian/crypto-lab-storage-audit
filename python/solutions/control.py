def forge(oracle) -> dict:
    # Control: answer as an honest server from the blocks still held,
    # with the lost block 0 and its tag taken as zero.
    v = oracle.audit()
    p = int(v["p"], 16)
    mu = sigma = 0
    for i, nu in v["challenge"]:
        mu += int(nu, 16) * int(v["blocks"].get(str(i), "0"), 16)
        sigma += int(nu, 16) * int(v["tags"].get(str(i), "0"), 16)
    return {"mu": format(mu % p, "x"), "sigma": format(sigma % p, "x")}
