import csv
import math
import os
import random
import sys

from hermes_state import PromotionMachine
from run_hermes_experiments import (BUDGET, PERIODS, TABLE_SIZE, seed_table,
                                    honest_world, _flood_and_honest)

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")

SOURCES = (1, 2, 3, 4, 5, 6, 8, 10, 12, 16, 20, 24, 32)


VARIANTS = (("source-fair slots, arrival order, age tie-break",
             True, "arrival", "age"),
            ("source-fair slots, arrival order", True, "arrival", "recent"),
            ("source-fair slots, round-robin", True, "source-rr", "recent"))


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))

def one_point(fair, sched, adv_sources, trials, seed, displace="recent"):
    promoted = 0
    delays = []
    for trial in range(trials):
        rng = random.Random(seed + 977 * trial + 31 * adv_sources
                            + int(fair) + 7 * len(sched))
        m = PromotionMachine(budget=BUDGET, cand_slots=4, quota_per_source=2,
                             fair_slots=fair, schedule=sched, rng=rng,
                             displace=displace)
        seed_table(m, TABLE_SIZE)
        target, honest_ep, seq = 0, "honest-new-ep", 10 ** 6 + 50
        resp = honest_world(target, honest_ep, seq)
        at = None
        for period in range(PERIODS):
            m.begin_period()
            _flood_and_honest(m, target, honest_ep, seq, adv_sources, period)
            m.run_promotions(resp)
            m.expire()
            e = m.entries.get(target)
            if e and e.endpoint == honest_ep:
                at = period + 1
                break
        if at is not None:
            promoted += 1
            delays.append(at)
    return promoted, delays


def main():
    trials = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    seed = 20260907
    rows = []
    for label, fair, sched, displace in VARIANTS:
        print("\n%s  (%d trials per point)" % (label, trials))
        print("  %-8s %8s %18s %10s" % ("sources", "promoted", "95% CI",
                                        "median delay"))
        for adv in SOURCES:
            k, delays = one_point(fair, sched, adv, trials, seed, displace)
            lo, hi = wilson(k, trials)
            med = sorted(delays)[len(delays) // 2] if delays else ""
            rows.append({
                "scheduling": label, "adv_sources": adv, "trials": trials,
                "promoted": k, "rate": round(k / trials, 4),
                "ci_low": round(lo, 4), "ci_high": round(hi, 4),
                "median_periods": med,
            })
            print("  %-8d %7.1f%% %8.1f%%-%5.1f%% %10s"
                  % (adv, 100 * k / trials, 100 * lo, 100 * hi, med))

    path = os.path.join(RESULTS, "hermes_liveness_sweep.csv")
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("\nwritten to", os.path.relpath(path, os.path.dirname(__file__)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
