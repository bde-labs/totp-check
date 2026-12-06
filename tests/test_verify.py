import unittest

from totp_check.verify import Attempt, Settings, verify_attempts, window_offsets

SEED20 = b"12345678901234567890"
EIGHT = Settings(digits=8)


def run(attempts, settings=EIGHT):
    return [(r["result"], r["offset"], r["step"])
            for r in verify_attempts(SEED20, [Attempt(t, c) for t, c in attempts], settings)]


class VerifyTests(unittest.TestCase):
    def test_goal_window_cases(self):
        self.assertEqual(run([(59, "94287082")]), [("accepted", 0, 1)])
        self.assertEqual(run([(89, "94287082")]), [("accepted", -1, 1)])
        self.assertEqual(run([(119, "94287082")]), [("no_match", None, None)])
        self.assertEqual(run([(30, "94287082")]), [("accepted", 0, 1)])
        self.assertEqual(run([(29, "94287082")]), [("no_match", None, None)])
        self.assertEqual(run([(29, "94287082")], EIGHT._replace(forward=1)), [("accepted", 1, 1)])
        self.assertEqual(run([(119, "94287082")], EIGHT._replace(back=2)), [("accepted", -2, 1)])
        self.assertEqual(run([(59, "94287082")], EIGHT._replace(back=0)), [("accepted", 0, 1)])
        self.assertEqual(run([(89, "94287082")], EIGHT._replace(back=0)), [("no_match", None, None)])
        self.assertEqual(run([(0, "84755224")]), [("accepted", 0, 0)])
        self.assertEqual(run([(10, "84755224")], EIGHT._replace(t0=10)), [("accepted", 0, 0)])
        self.assertEqual(run([(1111111109, "07081804")]), [("accepted", 0, 37037036)])
        self.assertEqual(run([(59, "287082")], Settings()), [("accepted", 0, 1)])

    def test_replay_rule(self):
        self.assertEqual(run([(59, "94287082"), (60, "94287082")]),
                         [("accepted", 0, 1), ("replay", -1, 1)])
        self.assertEqual(run([(59, "94287082"), (59, "94287082")]),
                         [("accepted", 0, 1), ("replay", 0, 1)])
        self.assertEqual(run([(60, "37359152"), (61, "94287082")]),
                         [("accepted", 0, 2), ("replay", -1, 1)])
        self.assertEqual(run([(59, "94287082"), (95, "37359152"), (120, "40338314")]),
                         [("accepted", 0, 1), ("accepted", -1, 2), ("accepted", 0, 4)])
        self.assertEqual(run([(59, "00000000"), (59, "94287082")]),
                         [("no_match", None, None), ("accepted", 0, 1)])
        self.assertEqual(run([(59, "94287082"), (150, "26969429"), (151, "1234")]),
                         [("accepted", 0, 1), ("no_match", None, None), ("malformed", None, None)])

    def test_window_order(self):
        self.assertEqual(list(window_offsets(0, 0)), [0])
        self.assertEqual(list(window_offsets(1, 0)), [0, -1])
        self.assertEqual(list(window_offsets(1, 1)), [0, -1, 1])
        self.assertEqual(list(window_offsets(3, 1)), [0, -1, 1, -2, -3])
        self.assertEqual(list(window_offsets(0, 2)), [0, 1, 2])

    def test_malformed_codes(self):
        for code in ("", "9428708", "942870822", "9428708a", " 4287082", "\u0669" * 8, "94287082\n"):
            self.assertEqual(run([(59, code)]), [("malformed", None, None)], repr(code))
        results = verify_attempts(SEED20, [Attempt(59, "x")], EIGHT)
        self.assertEqual(results, [{"index": 1, "time": 59, "result": "malformed", "offset": None, "step": None}])


if __name__ == "__main__":
    unittest.main()
