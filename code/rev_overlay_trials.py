import argparse
import csv
import os
import time

import overlay_sim as osim

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")


FAMILIES = (20260728, 20261200, 20261300)
EXPERIMENTS = {
    "e1": (osim.e1_budget_sweep, "sim_budget_sweep"),
    "e3": (osim.e3_bootstrap, "sim_bootstrap"),
    "e4": (osim.e4_capacity, "sim_capacity"),
    "e5": (osim.e5_convergence, "sim_convergence"),
}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--trials", type=int, default=10)
    p.add_argument("--families", default=",".join(str(f) for f in FAMILIES))
    p.add_argument("--only", default="e1,e3,e4,e5")
    a = p.parse_args()
    out_dir = os.path.join(RESULTS, "overlay_rev")
    os.makedirs(out_dir, exist_ok=True)
    for fam in (int(x) for x in a.families.split(",")):
        for name in a.only.split(","):
            fn, stem = EXPERIMENTS[name]
            t0 = time.perf_counter()
            args = argparse.Namespace(nodes=2000, boot=8, trials=a.trials, lookups=40,
                                      rounds=20, churn=0.05, converge_steps=30,
                                      e4_nodes=16384, e4_lookups=60, seed=fam)
            rows = [dict(family=fam, **r) for r in fn(args)]
            out = os.path.join(out_dir, "%s_%d.csv" % (stem, fam))
            with open(out, "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
                w.writeheader()
                w.writerows(rows)
            print("%s family %d: %d rows in %.0f s" % (name, fam, len(rows),
                                                      time.perf_counter() - t0), flush=True)


if __name__ == "__main__":
    main()
