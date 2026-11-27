import csv
import os
import random

from hermes_state import REVISED, PromotionMachine
from liveness_sweep import SOURCES, wilson
from run_hermes_experiments import (BUDGET, PERIODS, TABLE_SIZE, seed_table,
                                    honest_world, _flood_and_honest)

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")


def one_point(sched, adv_sources, trials, seed):
    promoted, delays = 0, []
    for trial in range(trials):
        rng = random.Random(seed + 977 * trial + 31 * adv_sources + 1 + 7 * len(sched))
        cfg = dict(REVISED, schedule=sched)
        m = PromotionMachine(budget=BUDGET, rng=rng, **cfg)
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


def main(trials=200, seed=20260907):
    rows = []
    for sched, label in (("arrival", "revised, arrival order"),
                         ("source-rr", "revised, round-robin")):
        for s in SOURCES:
            k, d = one_point(sched, s, trials, seed)
            lo, hi = wilson(k, trials)
            rows.append(dict(variant=label, adv_sources=s, trials=trials,
                             promoted_pct=round(100 * k / trials, 1),
                             ci_lo=round(100 * lo, 1), ci_hi=round(100 * hi, 1),
                             delay_median=sorted(d)[len(d) // 2] if d else ""))
            print(rows[-1])
    with open(os.path.join(RESULTS, "rev_liveness_revised.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
