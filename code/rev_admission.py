import csv
import os
import random

from hermes_state import REVISED, PromotionMachine
from run_hermes_experiments import (BUDGET, _flood_and_honest, honest_world,
                                    seed_table, TABLE_SIZE)
from revision_statemachine import wilson

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")
CMAX = 64
CLASSES = (1, 2, 4, 8, 16, 24, 32)
TRIALS = 40
PERIODS = 40


def run(gamma_cap, reserve, adv_sources, trial, seed=20260729):
    rng = random.Random(seed + 613 * trial + adv_sources)
    cfg = dict(REVISED, global_cands=CMAX, global_per_source=gamma_cap,
               reserve_frac=reserve, reserve_low_water=2, quota_per_source=2,
               cand_ttl=8, neg_ttl=20)
    m = PromotionMachine(budget=BUDGET, rng=rng, **cfg)
    seed_table(m, TABLE_SIZE)
    target, honest_ep, seq = 0, "honest-new-ep", 10 ** 6 + 50
    resp = honest_world(target, honest_ep, seq)
    admitted_at, promoted_at = None, None
    for period in range(PERIODS):
        m.begin_period()
        if _flood_and_honest(m, target, honest_ep, seq, adv_sources, period) \
                and admitted_at is None:
            admitted_at = period
        m.run_promotions(resp)
        m.expire()
        e = m.entries.get(target)
        if e and e.endpoint == honest_ep:
            promoted_at = period
            break
    return dict(per_class_cap=gamma_cap, reserve_frac=reserve,
                adv_sources=adv_sources, trial=trial,
                admitted=int(admitted_at is not None),
                admitted_period=admitted_at if admitted_at is not None else "",
                promoted=int(promoted_at is not None),
                delay=(promoted_at + 1) if promoted_at is not None else "")


def main():
    rows = [run(g, r, ms, t) for g in (CMAX, 32) for r in (0.0, 0.25)
            for ms in CLASSES for t in range(TRIALS)]
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, "rev_admission.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    summary = []
    for g in (CMAX, 32):
        for r in (0.0, 0.25):
            for ms in CLASSES:
                rs = [x for x in rows if x["per_class_cap"] == g
                      and x["reserve_frac"] == r and x["adv_sources"] == ms]
                adm = sum(x["admitted"] for x in rs)
                prom = sum(x["promoted"] for x in rs)
                lo, hi = wilson(adm, len(rs))
                when = sorted(x["admitted_period"] for x in rs if x["admitted"])
                summary.append(dict(per_class_cap=g, reserve_frac=r, adv_sources=ms,
                                    n=len(rs), admitted_pct=round(100 * adm / len(rs), 1),
                                    admitted_ci="[%.1f, %.1f]" % (100 * max(0.0, lo),
                                                                  100 * min(1.0, hi)),
                                    admitted_period_median=(when[(len(when) - 1) // 2]
                                                            if when else ""),
                                    admitted_period_max=max(when) if when else "",
                                    promoted_pct=round(100 * prom / len(rs), 1)))
    with open(os.path.join(RESULTS, "rev_admission_summary.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
        w.writeheader()
        w.writerows(summary)
    for s in summary:
        print(s)


if __name__ == "__main__":
    main()
