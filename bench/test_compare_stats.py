"""Check the registered ranks, resampling stream and decision boundaries."""

from fractions import Fraction
import hashlib
from itertools import islice
import json
from math import ceil, comb
import unittest

from analyze import TAIL_FLOOR, quantiles
from compare_stats import bootstrap_indices, exact_rank, intervals, verdict

# Twice the registered p99 tail floor: both sides of the floor plus
# two such cohorts and their intervening changes of binomial rank.
EXHAUSTIVE_N = 2 * TAIL_FLOOR
KEY = ("E3", "cold", "téšt", "eth_call")


def reference_indices(n, key):
    # Encode the same preimage from scratch and parse its hex digest as fields.
    encoded = json.dumps(list(key), separators=(",", ":"), ensure_ascii=True).encode("ascii")
    iteration = 0
    while True:
        payload = b"litepulse-paired-bootstrap-v1" + bytes([0]) + encoded
        payload += bytes.fromhex(f"{iteration:016x}")
        digest = hashlib.sha256(payload).hexdigest()
        for word in range(0, len(digest), 16):
            value = int(digest[word:word + 16], 16)
            quotient, remainder = divmod(value, n)
            if quotient < 2**64 // n:
                yield remainder
        iteration += 1


class StatisticsTest(unittest.TestCase):
    def test_exact_binomial_ranks(self):
        for n in range(6):
            self.assertIsNone(exact_rank(n))
        for n in range(6, EXHAUSTIVE_N + 1):
            cumulative = 0
            for i in range(n):
                cumulative += comb(n, i)
                if Fraction(cumulative, 2**n) > Fraction(1, 40):
                    self.assertEqual(exact_rank(n), i, n)
                    break

    def test_indices(self):
        # 2**63 + 1 rejects nearly half the words, so this tests rejection
        # as well as counter transitions and non-ASCII stratum encoding.
        for n in (1, 3, 6, TAIL_FLOOR, 2**63 + 1, 2**64):
            expected = list(islice(reference_indices(n, KEY), EXHAUSTIVE_N))
            self.assertEqual(list(islice(bootstrap_indices(n, KEY), EXHAUSTIVE_N)), expected)

    def test_quantiles(self):
        for n in range(1, EXHAUSTIVE_N + 1):
            ordered = list(range(1, n + 1))
            observed = quantiles(reversed(ordered))
            expected = {"n": n, "max": n, **{f"p{p}": ceil(Fraction(p * n, 100)) for p in (50, 90, 99)}}
            self.assertEqual(observed, expected)

    def test_intervals(self):
        pairs = [(12, 3), (220, 20), (33, 15), (20, 4), (100, 7), (40, 10)]
        go, rust = zip(*pairs, strict=True)
        ratios = sorted(Fraction(g, r) for g, r in pairs)
        stream = reference_indices(len(pairs), KEY)
        draws = []
        for _ in range(9999):
            sample = list(islice(stream, len(pairs)))
            gs = sorted(go[index] for index in sample)
            rs = sorted(rust[index] for index in sample)
            draws.append(Fraction(gs[2] + gs[3], rs[2] + rs[3]))
        draws.sort()
        result = intervals(pairs, KEY)
        self.assertEqual(result, intervals(pairs, KEY))
        self.assertEqual(result["ratio_of_medians"], float(Fraction(73, 17)))
        self.assertEqual(result["median_of_ratios"], float(Fraction(9, 2)))
        self.assertEqual(result["bootstrap_95"], [float(draws[249]), float(draws[9749])])
        self.assertEqual(result["order_statistics_95"], [float(ratios[0]), float(ratios[-1])])
        self.assertIsNone(intervals(pairs[:5], KEY)["bootstrap_95"])
        self.assertIsNone(intervals(pairs, KEY, traced=True)["ratio_of_medians"])

    def test_verdict(self):
        cases = [
            ((2, 3), (2, 4), "at least 2x faster"),
            ((1.99, 3), (2, 3), "faster"),
            ((2, 3), (1.99, 3), "faster"),
            ((1.01, 3), (1.01, 3), "faster"),
            ((1, 3), (1.01, 3), "no difference shown"),
            ((1.01, 3), (1, 3), "no difference shown"),
            ((0.5, 0.99), (0.5, 0.99), "slower"),
            ((0.5, 1), (0.5, 0.99), "no difference shown"),
            ((0.5, 0.99), (0.5, 1), "no difference shown"),
            ((0.5, 0.99), (1.01, 3), "no difference shown"),
        ]
        for first, second, expected in cases:
            self.assertEqual(verdict(first, second), expected)
