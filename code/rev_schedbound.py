import csv
import math
import os
import random

from hermes_state import REVISED, PromotionMachine
from run_hermes_experiments import (PERIODS, TABLE_SIZE, seed_table, honest_world,
                                    _flood_and_honest)

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")


def main(trials=15, seed=20260729):
    rows = []
    for adv_sources in (2, 8, 32):
        for budget in (4, 16):
            for gper in (8, 32):
                for ttl in (2, 8):
                    for trial in range(trials):
                        rng = random.Random(seed + 17 * trial + adv_sources
                                            + budget + gper + ttl)
                        cfg = dict(REVISED, global_per_source=gper, cand_ttl=ttl)
                        m = PromotionMachine(budget=budget, rng=rng, **cfg)
                        seed_table(m, TABLE_SIZE)
                        target, honest_ep = 0, "honest-new-ep"
                        seq = 10 ** 6 + 50
                        resp = honest_world(target, honest_ep, seq)
                        admitted_at, promoted_at, mbar = None, None, 0
                        for period in range(PERIODS):
                            m.begin_period()
                            if _flood_and_honest(m, target, honest_ep, seq,
                                                 adv_sources, period) \
                                    and admitted_at is None:
                                admitted_at = period
                            mbar = max(mbar, m.active_sources())
                            m.run_promotions(resp)
                            m.expire()
                            e = m.entries.get(target)
                            if e and e.endpoint == honest_ep:
                                promoted_at = period
                                break
                        if admitted_at is None or promoted_at is None:
                            delay, bound, ok = "", "", ""
                        else:
                            delay = promoted_at - admitted_at + 1
                            bound = math.ceil(mbar / budget)
                            ok = int(delay <= bound)
                        rows.append({
                            "adv_sources": adv_sources, "budget": budget,
                            "global_per_source": gper, "cand_ttl": ttl,
                            "trial": trial, "mbar": mbar,
                            "admitted": int(admitted_at is not None),
                            "promoted": int(promoted_at is not None),
                            "delay_periods": delay, "predicted_bound": bound,
                            "within_bound": ok,


                            "d_v": math.ceil(mbar / budget),
                            "ttl_sufficient": int(ttl > math.ceil(mbar / budget)),
                        })
    with open(os.path.join(RESULTS, "rev_schedbound.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    n = len(rows)
    prom = sum(r["promoted"] for r in rows)
    within = sum(1 for r in rows if r["within_bound"] == 1)
    short = [r for r in rows if r["ttl_sufficient"] == 0]
    print("runs %d promoted %d within bound %d" % (n, prom, within))
    print("lifetime below D_v: %d runs, %d of them promoted" % (
        len(short), sum(r["promoted"] for r in short)))
    print("not promoted with lifetime sufficient: %d" % sum(
        1 for r in rows if r["promoted"] == 0 and r["ttl_sufficient"] == 1))
    for b in (4, 16):
        for a in (2, 8, 32):
            sel = [r for r in rows if r["budget"] == b and r["adv_sources"] == a]
            print("beta=%d m_s=%d promoted %d/%d within %d max delay %s" % (
                b, a, sum(r["promoted"] for r in sel), len(sel),
                sum(1 for r in sel if r["within_bound"] == 1),
                max((r["delay_periods"] for r in sel if r["delay_periods"] != ""), default="-")))


if __name__ == "__main__":
    main()
