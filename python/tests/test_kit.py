import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    AUDIT_MESSAGE,
    CLOSED_MESSAGE,
    EXERCISES,
    FIRST_MESSAGE,
    GAME_BYTES,
    P,
    RETURN_MESSAGE,
    GameError,
    PorGame,
    challenge_of,
    draw,
    element_of,
    hex32,
    prf,
    view_of,
)

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "server.py").read_text(encoding="utf-8")
# Derived before implementation (docs/attack-challenge.md).
EXPECTED = {"no-prf": 1, "reused-key": 1, "replayed-challenge": 1, "sw-private": 0}
EXPECTED_CONTROL = {"no-prf": 1, "reused-key": 0, "replayed-challenge": 0, "sw-private": 0}
GOOD = "def forge(oracle):\n    oracle.audit()\n    return {'mu': '0', 'sigma': '1'}\n"


def byte(b):
    return lambda n: bytes((b * 37 + i * 11) % 256 for i in range(n))


def wins(exercise, source, games=range(3)):
    with run_game.Runner(source) as runner:
        return sum(runner.play(PorGame(exercise, byte(g)))[0] for g in games)


def play(source, exercise="sw-private", b=0):
    return run_game.play(source, exercise, PorGame(exercise, byte(b)))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["forge"]


class Replay:
    """An oracle that replays the view the page recorded."""

    def __init__(self, view):
        self.view = view

    def audit(self, argument=None):
        return self.view


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        key = data["prfKey"].encode("ascii")
        for v in data["prf"]:
            self.assertEqual(hex32(prf(key, v["i"])), v["f"])
        self.assertEqual(len(data["cases"]), 8)
        worked, control = load(WORKED), load(CONTROL)
        for case in data["cases"]:
            g = draw(case["exercise"], bytes.fromhex(case["bytes"]))
            # The kit rebuilds the page's view from the same bytes, with its own code.
            self.assertEqual(view_of(g), case["view"], case["exercise"])
            self.assertEqual(worked(Replay(case["view"])), case["worked"]["answer"], case["exercise"])
            self.assertEqual(game_module.verify(g, case["worked"]["answer"]), case["worked"]["won"], case["exercise"])
            self.assertEqual(control(Replay(case["view"])), case["control"]["answer"], case["exercise"])
            self.assertEqual(game_module.verify(g, case["control"]["answer"]), case["control"]["won"], case["exercise"])

    def test_brief_kat_a_and_b(self):
        import hashlib
        key = b"storage-audit-prf-key"
        alpha = int.from_bytes(hashlib.sha256(b"alpha").digest(), "big") % P
        m = [int.from_bytes(hashlib.sha256(b"block" + str(i).encode()).digest()[:15], "big") for i in range(8)]
        s = [(alpha * m[i] + prf(key, i)) % P for i in range(8)]
        self.assertEqual(m[0], 0x3da2892d37823d9298e1d5011d7dcf)
        self.assertEqual(s[0], 0x20e95a8834625d2115045c222a45b27e)
        q = [(1, 3), (4, 7), (6, 11)]
        self.assertEqual(sum(nu * m[i] for i, nu in q) % P, 0x8f1e557731a74dcd68d9d7590e6319a)
        self.assertEqual(sum(nu * s[i] for i, nu in q) % P, 0x2a4d0e80942bb2dd7c44f4c0381616fb)

    def test_worked_program_control_and_starter_win_exactly_as_predicted(self):
        for exercise in EXERCISES:
            self.assertEqual(wins(exercise, WORKED), 3 * EXPECTED[exercise], exercise)
            self.assertEqual(wins(exercise, CONTROL, range(2)), 2 * EXPECTED_CONTROL[exercise], exercise)
            self.assertEqual(wins(exercise, STARTER, range(2)), 0, exercise)

    def test_the_view_and_the_challenge(self):
        for exercise in EXERCISES:
            v = PorGame(exercise, byte(5)).audit()
            self.assertEqual(sorted(v["blocks"], key=int), [str(i) for i in range(1, 16)])
            self.assertEqual(v["challenge"][0][0], 0)
            self.assertEqual(len(v["challenge"]), 4)
            self.assertEqual(v["previous"]["challenge"] == v["challenge"], exercise == "replayed-challenge")
        order = bytes(0 if j == 9 else 1 if j in (4, 13) else 200 for j in range(15))
        self.assertEqual([i for i, _ in challenge_of(order, bytes(64))], [0, 5, 10, 14])
        self.assertEqual(element_of(bytes([0xFF] * 16)), 1)

    def test_audit_arguments_answers_and_sticky_failure(self):
        for bad in (0, [1], "x", {"a": 1}):
            g = PorGame("sw-private", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(AUDIT_MESSAGE)):
                g.audit(bad)
            with self.assertRaisesRegex(GameError, re.escape(AUDIT_MESSAGE)):
                g.audit()
        twice = PorGame("sw-private", byte(1))
        twice.audit()
        with self.assertRaisesRegex(GameError, re.escape(AUDIT_MESSAGE)):
            twice.audit([])
        with self.assertRaisesRegex(GameError, re.escape(FIRST_MESSAGE)):
            PorGame("sw-private", byte(1)).finish({"mu": "0", "sigma": "0"})
        for answer in (None, 5, {"mu": hex32(P), "sigma": "0"}, {"mu": "0", "sigma": "F"}, {"mu": "0"}, {"mu": "0", "sigma": "0", "x": 1}, {"mu": 0, "sigma": 0}, {"mu": "1" * 33, "sigma": "0"}):
            g = PorGame("no-prf", byte(1))
            g.audit()
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                g.finish(answer)
        done = PorGame("sw-private", byte(1))
        done.audit()
        done.finish({"mu": "0", "sigma": "0"})
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            done.audit()
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            PorGame("dp", byte(1))

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            PorGame("sw-private")
        source.assert_called_once_with(GAME_BYTES)

    def test_oracle_offers_audit_and_nothing_else(self):
        probe = (
            "def forge(oracle):\n"
            "    assert dir(oracle) == ['audit'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: audit>', repr(oracle)\n"
            "    for name in ('_game', '_calls', 'finish', '_closed', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    oracle.audit()\n"
            "    return {'mu': '0', 'sigma': '1'}\n"
        )
        self.assertFalse(play(probe)[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'PorGame':\n"
            "        return True\n"
            "    # The game's secrets: a dict whose 'alpha' is an int. (Python 3.14 interns names,\n"
            "    # so a dict 'alpha' -> 'alpha' exists anyway; check the value's type.)\n"
            "    return type(value) is dict and type(value.get('alpha')) is int\n"
            "def forge(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    oracle.audit()\n"
            "    return {'mu': '0', 'sigma': '1'}\n"
        )
        self.assertFalse(play(search)[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = PorGame("sw-private", byte(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["forge"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def forge(oracle):\n    return oracle.alpha\n", "The oracle has no method 'alpha'. This game offers: audit."),
            ("def forge(oracle):\n    oracle._calls = 0\n    return {}\n", "The oracle is read-only."),
            ("def forge(oracle):\n    return oracle.finish({})\n", "The oracle has no method 'finish'. This game offers: audit."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def forge(oracle):\n{before}    try:\n        {call}\n    except Exception:\n        pass\n    return {{'mu': '0', 'sigma': '1'}}\n"
        for before, call in (("", "oracle.audit(1)"), ("    oracle.audit()\n", "oracle.audit()")):
            source = caught.format(before=before, call=call)
            game = PorGame("sw-private", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(AUDIT_MESSAGE), msg=source):
                run_game.play(source, "sw-private", game)
            with self.assertRaises(GameError):
                game.finish({"mu": "0", "sigma": "1"})

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{'mu': '0'}", RETURN_MESSAGE), ("['0', '1']", RETURN_MESSAGE), ("{'mu': 0, 'sigma': 1}", RETURN_MESSAGE),
                                ("{'mu': 'G', 'sigma': '1'}", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def forge(oracle):\n    oracle.audit()\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = "async def forge(oracle):\n    v = await oracle.audit()\n    return {'mu': v['previous']['mu'], 'sigma': v['previous']['sigma']}\n"
        forgotten = "async def forge(oracle):\n    oracle.audit()\n    return {'mu': '0', 'sigma': '1'}\n"
        self.assertTrue(play(awaited, "replayed-challenge")[0])
        with self.assertRaisesRegex(GameError, "Await every oracle.audit call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def forge(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef forge(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef forge(oracle):\n    time.sleep(3)\n    return {}\n", "sw-private", PorGame("sw-private", byte(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/worked.py", "--exercise", "reused-key", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("reused-key: 5/5 audits passed without block 0", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def forge(oracle) -> dict:\n    return oracle.alpha\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "no-prf", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'alpha'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "server.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)


if __name__ == "__main__":
    unittest.main()
