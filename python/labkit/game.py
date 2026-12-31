"""Native mirror of the Storage Audit Challenge: a server that lost block 0 tries to pass an audit.

Written separately from the page (src/challenge/por-game.ts) from the same
rules, and checked against it: python/fixtures/cases.json holds games the page
drew from fixed bytes, and this kit must rebuild the same view from the same
bytes and reach the same verdicts.

Shacham-Waters, private verification, one sector per block:
    tag      sigma_i = alpha * m_i + f_k(i)            (mod p, p = 2^127 - 1)
    PRF      f_k(i)  = HMAC-SHA-256(k, i as 4 bytes big-endian) mod p
    response mu = sum nu_i m_i,  sigma = sum nu_i sigma_i
    verify   sigma == alpha * mu + sum nu_i f_k(i)     (mod p)
Field elements travel as lowercase hex text.
"""

import hashlib
import hmac
import secrets

P = 2 ** 127 - 1
BLOCKS = 16
LOST = 0
CHALLENGE_SIZE = 4
B = 15
LAYOUT = {
    "fileA": (0, 240), "fileB": (240, 480), "alphaA": (480, 496), "keyA": (496, 528),
    "alphaB": (528, 544), "keyB": (544, 576), "prevOrder": (576, 591), "prevNu": (591, 655),
    "curOrder": (655, 670), "curNu": (670, 734),
}
GAME_BYTES = 734
EXERCISES = ("no-prf", "reused-key", "replayed-challenge", "sw-private")

# The same refusal texts as the page (src/challenge/por-game.ts).
AUDIT_MESSAGE = "oracle.audit() takes no arguments and may be called once per game."
RETURN_MESSAGE = 'Return {"mu": <hex>, "sigma": <hex>}: each 1 to 32 lowercase hex digits, a value below p = 2^127 \u2212 1.'
FIRST_MESSAGE = "Call oracle.audit() first: it gives you the challenge."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def prf(key, i):
    """f_k(i) = HMAC-SHA-256(key, uint32 big-endian i) mod p."""
    return int.from_bytes(hmac.new(key, i.to_bytes(4, "big"), hashlib.sha256).digest(), "big") % P


def element_of(data):
    """16 bytes -> Z_p \\ {0}: top bit cleared, reduced, 0 read as 1."""
    x = int.from_bytes(bytes([data[0] & 0x7F]) + data[1:16], "big") % P
    return x or 1


def challenge_of(order, nus):
    others = sorted(range(1, BLOCKS), key=lambda b: (order[b - 1], b))[:CHALLENGE_SIZE - 1]
    items = [LOST] + sorted(others)
    return [(i, element_of(nus[16 * j:16 * j + 16])) for j, i in enumerate(items)]


def parse_element(text):
    """Strict: 1-32 lowercase hex digits, value below p. Anything else is None."""
    if type(text) is not str or not 1 <= len(text) <= 32 or any(ch not in "0123456789abcdef" for ch in text):
        return None
    x = int(text, 16)
    return x if x < P else None


def hex32(x):
    return format(x, "032x")


def draw(exercise, data):
    """Everything one game holds, from its bytes."""
    part = lambda name: data[LAYOUT[name][0]:LAYOUT[name][1]]
    blocks = lambda raw: [int.from_bytes(raw[B * i:B * (i + 1)], "big") for i in range(BLOCKS)]

    def keys(alpha_raw, key):
        f = [0] * BLOCKS if exercise == "no-prf" else [prf(key, i) for i in range(BLOCKS)]
        return element_of(alpha_raw), f

    alpha_a, f_a = keys(part("alphaA"), part("keyA"))
    alpha_b, f_b = (alpha_a, f_a) if exercise == "reused-key" else keys(part("alphaB"), part("keyB"))
    m_a, m_b = blocks(part("fileA")), blocks(part("fileB"))
    previous = challenge_of(part("prevOrder"), part("prevNu"))
    current = previous if exercise == "replayed-challenge" else challenge_of(part("curOrder"), part("curNu"))
    return {
        "alpha": alpha_a, "f": f_a, "m_a": m_a, "s_a": [(alpha_a * m + f_a[i]) % P for i, m in enumerate(m_a)],
        "m_b": m_b, "s_b": [(alpha_b * m + f_b[i]) % P for i, m in enumerate(m_b)],
        "previous": previous, "current": current,
    }


def view_of(g):
    """What the server holds and is asked: the dict oracle.audit() returns."""
    mu = sum(nu * g["m_a"][i] for i, nu in g["previous"]) % P
    sigma = sum(nu * g["s_a"][i] for i, nu in g["previous"]) % P
    wire = lambda q: [[i, hex32(nu)] for i, nu in q]
    return {
        "p": hex32(P),
        "lost": LOST,
        "blocks": {str(i): hex32(m) for i, m in enumerate(g["m_a"]) if i != LOST},
        "tags": {str(i): hex32(s) for i, s in enumerate(g["s_a"]) if i != LOST},
        "other": {"blocks": [hex32(m) for m in g["m_b"]], "tags": [hex32(s) for s in g["s_b"]]},
        "previous": {"challenge": wire(g["previous"]), "mu": hex32(mu), "sigma": hex32(sigma)},
        "challenge": wire(g["current"]),
    }


def verify(g, answer):
    mu, sigma = parse_element(answer["mu"]), parse_element(answer["sigma"])
    return sigma == (g["alpha"] * mu + sum(nu * g["f"][i] for i, nu in g["current"])) % P


class PorGame:
    """One game with a sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle
    with the method audit and nothing else, as the page does.
    """

    def __init__(self, exercise="sw-private", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        data = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(data, (bytes, bytearray)) or len(data) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        self._exercise = exercise
        self._game = draw(exercise, bytes(data))
        self._calls = 0
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def audit(self, argument=None):
        """audit() -> dict: the server's storage and the current challenge."""
        self._check_open()
        if not (argument is None or argument == []) or self._calls:
            self._fail(GameError(AUDIT_MESSAGE))
        self._calls += 1
        return view_of(self._game)

    def finish(self, answer):
        """Score once: True when the client's verifier accepts."""
        self._check_open()
        if not self._calls:
            self._fail(GameError(FIRST_MESSAGE))
        ok = type(answer) is dict and sorted(answer) == ["mu", "sigma"] and parse_element(answer["mu"]) is not None and parse_element(answer["sigma"]) is not None
        if not ok:
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        return verify(self._game, answer)
