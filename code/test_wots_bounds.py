import json
import os
import random
import sys

from hbs_frontier import (payload_bytes, verify_hashes_exact,
                          verify_hashes_lower, verify_hashes_worst,
                          wots_lengths)
from record_budget import conservative_crypto_bound

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "..", "results")
N = 16
CASES = []


def case(name):
    def wrap(fn):
        CASES.append((name, fn))
        return fn
    return wrap


def exact_v_single_chain(lgw, h, digest):
    w = 2 ** lgw
    b = digest % w
    c = (w - 1) - b
    return ((w - 1) - b) + ((w - 1) - c) + h


@case("finite n=16 certificate: both bounds increase, including e=127 to 128")
def finite_monotonicity_certificate():
    lower, upper = [], []
    for e in range(1, 129):
        w = 1 << e
        len1 = (8 * N + e - 1) // e
        checksum_max = len1 * (w - 1)
        len2, remainder = 0, checksum_max
        while remainder:
            len2 += 1
            remainder //= w
        assert (len1, len2) == wots_lengths(N, e), e
        lo, hi = len2 * (w - 1), (len1 + len2) * (w - 1)
        assert lo == verify_hashes_lower(N, e, 0), e
        assert hi == verify_hashes_worst(N, e, 0), e
        lower.append(lo)
        upper.append(hi)
    assert all(a < b for a, b in zip(lower, lower[1:]))
    assert all(a < b for a, b in zip(upper, upper[1:]))

    budget = conservative_crypto_bound()
    expected_first = (11, 12, 13, 15, 16, 19, 22, 26, 32, 43, 64, 128, 128)
    for h, first in enumerate(expected_first):
        admissible = [e for e in range(1, 129)
                      if payload_bytes(N, e, h) <= budget]
        assert min(admissible) == first, (h, first, admissible)
        assert min(admissible, key=lambda e: lower[e - 1]) == first
        assert min(admissible, key=lambda e: upper[e - 1]) == first
    assert all(payload_bytes(N, e, 13) > budget for e in range(1, 129))

    for e in (128, 129, 256, 1024):
        assert wots_lengths(N, e) == (1, 1)
        assert verify_hashes_lower(N, e, 0) == (1 << e) - 1
        assert verify_hashes_worst(N, e, 0) == 2 * ((1 << e) - 1)
    return True, ("128 exact coefficient pairs, 127 adjacent comparisons, "
                  "13 height minima, and the one-chain closed forms")


@case("the all-one digest attains L, including partial most-significant digits")
def all_one_digest_attainment():
    count, partial = 0, 0
    for n in (1, 2, 3, 16, 24, 32):
        digest = (1 << (8 * n)) - 1
        for e in range(1, 8 * n + 18):
            w = 1 << e
            len1, len2 = wots_lengths(n, e)
            r = 8 * n - e * (len1 - 1)
            assert 1 <= r <= e
            digits = [(digest >> (e * i)) & (w - 1) for i in range(len1)]
            assert all(value == w - 1 for value in digits[:-1])
            assert digits[-1] == (1 << r) - 1
            checksum = sum(w - 1 - value for value in digits)
            assert checksum == w - (1 << r) and 0 <= checksum < w
            checksum_digits = [(checksum >> (e * j)) & (w - 1)
                               for j in range(len2)]
            assert sum(checksum_digits) == checksum
            assert all(value == 0 for value in checksum_digits[1:])
            for h in (0, 3, 12):
                assert verify_hashes_exact(n, e, h, digest) == \
                    verify_hashes_lower(n, e, h), (n, e, h)
                count += 1
            partial += int(r != e)
    return True, "%d witness counts, including %d partial-top-digit cases" % (count, partial)


@case("at h = 11 and 12 the size budget forces len1 = len2 = 1")
def forced_regime():
    budget = conservative_crypto_bound()
    ok, detail = True, []
    for h in (11, 12):
        admissible = [lgw for lgw in range(1, 257)
                      if payload_bytes(N, lgw, h) <= budget]
        smallest = min(admissible)
        lens = {wots_lengths(N, lgw) for lgw in admissible}
        ok = ok and smallest == 8 * N and lens == {(1, 1)}
        detail.append("h=%d smallest log2 w %d, chain counts %s"
                      % (h, smallest, sorted(lens)))
    return ok, "; ".join(detail)


@case("L = V exactly and W = 2(w-1)+h is strictly larger, for each fixed w")
def l_equals_v_not_w():
    rng = random.Random(20260911)
    ok = True
    for h in (11, 12):
        for lgw in (8 * N, 8 * N + 1, 8 * N + 7, 200, 256):
            w = 2 ** lgw
            assert wots_lengths(N, lgw) == (1, 1), lgw
            L = verify_hashes_lower(N, lgw, h)
            W = verify_hashes_worst(N, lgw, h)
            for _ in range(64):
                d = rng.getrandbits(8 * N)
                V = exact_v_single_chain(lgw, h, d)
                ok = ok and V == L == (w - 1) + h
            ok = ok and W == 2 * (w - 1) + h and W > L
            ok = ok and W - L == w - 1
    return ok, "V = L = (w-1)+h and W - L = w-1 > 0 at every tested w"


@case("the minimum over admissible w is at w = 2^(8n), about 3.40e38")
def minimum_at_smallest_w():
    h = 11
    costs = {lgw: verify_hashes_lower(N, lgw, h)
             for lgw in (8 * N, 8 * N + 1, 8 * N + 16)}
    increasing = costs[8 * N] < costs[8 * N + 1] < costs[8 * N + 16]
    value = costs[8 * N]
    ok = increasing and value == 2 ** 128 - 1 + h and \
        abs(value / 3.40e38 - 1) < 0.01
    return ok, "L at w=2^128 is %.3e, increasing in w %s" % (value, increasing)


@case("the closed forms agree with a digit-by-digit count at small n")
def closed_forms_match_enumeration():
    ok = True
    checked = 0
    for n in (1, 2):
        for lgw in (1, 2, 4, 8, 8 * n):
            for h in (0, 3):
                lo = verify_hashes_lower(n, lgw, h)
                hi = verify_hashes_worst(n, lgw, h)
                seen = [verify_hashes_exact(n, lgw, h, d)
                        for d in range(1 << (8 * n))]
                ok = ok and min(seen) >= lo and max(seen) <= hi
                ok = ok and min(seen) == lo
                if wots_lengths(n, lgw) == (1, 1):
                    ok = ok and set(seen) == {lo} and hi == lo + (2**lgw - 1)
                checked += len(seen)
    return ok, "%d exact per-digest counts, bounds hold, L attained" % checked


@case("the count budget K and the h = 4 margin are what the text says")
def budget_and_margin():
    cal = json.load(open(os.path.join(RESULTS, "hash_calibration.json")))
    t_hash_ns = cal["hash_ns"]
    theta, t0_us = 10, 440.4
    K = theta * t0_us * 1e3 / t_hash_ns
    L4 = verify_hashes_lower(N, 16, 4)
    W2 = verify_hashes_worst(N, 13, 2)
    L3 = verify_hashes_lower(N, 15, 3)
    W3 = verify_hashes_worst(N, 15, 3)
    margin = L4 / K - 1
    ok = (W2 <= K) and (L3 <= K < W3) and (L4 > K) and 0 < margin < 0.10
    return ok, ("K = %.4g evaluations; h=2 W %.4g <= K; h=3 L %.4g <= K < W "
                "%.4g; h=4 L %.4g exceeds K by %.1f%%"
                % (K, W2, L3, W3, L4, 100 * margin))


def main():
    passed = 0
    for name, fn in CASES:
        try:
            ok, detail = fn()
        except Exception as exc:
            ok, detail = False, "raised %s: %s" % (type(exc).__name__, exc)
        passed += bool(ok)
        print("  %-66s %s   %s" % (name, "pass" if ok else "FAIL", detail))
    print("\n%d of %d bound checks pass" % (passed, len(CASES)))
    return 0 if passed == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
