"""Compute the registered paired intervals and latency distributions."""

from fractions import Fraction
from hashlib import sha256
import json
import struct
from itertools import islice
from statistics import median

from analyze import quantiles

BOOTSTRAP_RESAMPLES = 9_999  # Registered comparison percentile procedure.
BOOTSTRAP_RANKS = (250, 9_750)  # One-based ranks of its 2.5% and 97.5% points.
BOOTSTRAP_SEED = b"litepulse-paired-bootstrap-v1\0"
MIN_INTERVAL_PAIRS = 6  # 1 - 2/2**5 < .95, while 1 - 2/2**6 >= .95.
WORD_SPACE = 1 << 64  # Each index candidate is an unsigned 64-bit word.
TAIL_DENOMINATOR = 40  # Exact one-sided probability 0.025 = 1/40.


def distributions(values):
    values = list(values)
    return {"median": median(values) if values else None, **quantiles(values)}


def exact_rank(n):
    """Return the largest one-based lower rank with binomial tail <= 1/40."""
    if n < MIN_INTERVAL_PAIRS:
        return None
    limit = (1 << n) // TAIL_DENOMINATOR
    term = total = 1  # C(n, 0)
    k = 1
    while True:
        term = term * (n - k + 1) // k
        if total + term > limit:
            return k
        total += term
        k += 1


def bootstrap_indices(n, key):
    """Yield uniform offsets using the byte stream defined in COMPARE.md."""
    if not 1 <= n <= WORD_SPACE:
        raise ValueError("bootstrap population must fit the index word")
    prefix = BOOTSTRAP_SEED + json.dumps(key, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    state = sha256(prefix)
    cutoff = WORD_SPACE - WORD_SPACE % n
    counter = 0
    while True:
        block = state.copy()
        block.update(counter.to_bytes(8, "big"))
        counter += 1
        for (word,) in struct.iter_unpack(">Q", block.digest()):
            if word < cutoff:
                yield word % n


def twice_median(values):
    ordered = sorted(values)
    n = len(ordered)
    return ordered[(n - 1) // 2] + ordered[n // 2]


def verdict(bootstrap, order):
    if bootstrap is None or order is None:
        return "no difference shown"
    if min(bootstrap[0], order[0]) >= 2:
        return "at least 2x faster"
    if min(bootstrap[0], order[0]) > 1:
        return "faster"
    if max(bootstrap[1], order[1]) < 1:
        return "slower"
    return "no difference shown"


def intervals(pairs, key, *, traced=False):
    values = {"ratio_of_medians": None, "median_of_ratios": None,
              "bootstrap_95": None, "order_statistics_95": None,
              "verdict": "no difference shown"}
    if traced or not pairs:
        return values
    go, rust = zip(*pairs, strict=True)
    if min(go) <= 0 or min(rust) <= 0:
        raise ValueError("paired latencies must be positive")
    ratios = sorted(Fraction(g, r) for g, r in pairs)
    values["ratio_of_medians"] = float(Fraction(twice_median(go), twice_median(rust)))
    values["median_of_ratios"] = float(median(ratios))
    n = len(pairs)
    k = exact_rank(n)
    if k is None:
        return values

    indices = bootstrap_indices(n, key)
    resamples = []
    for _ in range(BOOTSTRAP_RESAMPLES):
        draw = list(islice(indices, n))
        resamples.append(Fraction(twice_median(go[i] for i in draw),
                                  twice_median(rust[i] for i in draw)))
    resamples.sort()
    bootstrap = tuple(resamples[rank - 1] for rank in BOOTSTRAP_RANKS)
    order = (ratios[k - 1], ratios[n - k])
    values.update(bootstrap_95=list(map(float, bootstrap)), order_statistics_95=list(map(float, order)),
                  verdict=verdict(bootstrap, order))
    return values
