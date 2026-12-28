"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

SCENARIOS = json.loads((ROOT / "fixtures" / "attempts.json").read_text(encoding="utf-8"))["scenarios"]


class BeaconLockTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-attempts-open"
    SOLUTION = STARTER = "which_attempts_open.py"
    # This program says that a later signature also opens an earlier lock.
    CONTROL = ('signature["round"] == lock["round"]', 'signature["round"] >= lock["round"]')
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_attempts_worked_out_by_hand_are_reproduced(self):
        for one in SCENARIOS:
            with self.subTest(one["why"]):
                latest, attempts = one["latest_round"], one["attempts"]
                self.assertEqual([oracle.read_attempt(latest, attempt)[0] for attempt in attempts], one["opens"])
                game = oracle.create_game(self.EXERCISE, (latest, attempts))
                self.assertEqual([outcome.answer for outcome in game._round.run()], one["opens"])
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["opens"])

    def test_every_scenario_makes_sense_and_all_answers_are_equally_likely(self):
        answers = Counter()
        for _ in range(3000):
            latest, attempts = oracle.draw_scenario()
            self.assertEqual([one["attempt"] for one in attempts], oracle.ATTEMPTS)
            self.assertTrue(all(5 <= number <= 9 for number in latest.values()))
            for one in attempts:
                self.assertTrue(1 <= one["locked_to"]["round"] <= 12 and 1 <= one["signature"]["round"] <= 12)
            right, *careless = zip(*(oracle.read_attempt(latest, one) for one in attempts))
            self.assertNotIn(right, careless)
            answers[right] += 1
        # C(8,3) + C(8,4) = 126 lists, 24 games each on average. 5 is about one deviation.
        self.assertEqual(len(answers), 126)
        self.assertLess(max(answers.values()), 65)

    def test_the_toy_pairing_has_the_property_that_the_scheme_needs(self):
        a, b = oracle.random_scalar(), oracle.random_scalar()
        self.assertEqual(pow(oracle.G, oracle.R, oracle.P), 1)
        self.assertNotEqual(oracle.G, 1)
        self.assertEqual(oracle.pairing(a, b), pow(oracle.pairing(1, b), a, oracle.P))
        self.assertEqual(oracle.pairing(a, b), pow(oracle.pairing(a, 1), b, oracle.P))
        beacon = oracle.Beacon(3)
        # The equation of the page's beacon exhibit: e(signature, base) = e(point of the round, public key).
        for number, signature in beacon.published.items():
            point = oracle.hash_to_point(oracle.round_message(number))
            self.assertEqual(oracle.pairing(signature, oracle.BASE), oracle.pairing(point, beacon.public))
        with self.assertRaises(ValueError):
            oracle.pairing(0, b)

    def test_the_sealed_message_opens_only_unchanged(self):
        key = bytes(range(32))
        payload = oracle.seal(key, oracle.TEXT, 4)
        self.assertEqual(oracle.unseal(key, payload, 4), oracle.TEXT)
        self.assertIsNone(oracle.unseal(key, payload, 5))
        self.assertIsNone(oracle.unseal(bytes(32), payload, 4))
        self.assertIsNone(oracle.unseal(key, (payload[0], oracle._flip(payload[1], 0), payload[2]), 4))


if __name__ == "__main__":
    unittest.main()
