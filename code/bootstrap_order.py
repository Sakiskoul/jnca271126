import argparse
import csv
import math
import os
import random

import overlay_sim as s

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")


def analytic(captured: int, n_boot: int, alpha: int) -> float:
    if captured < alpha:
        return 0.0
    return math.comb(captured, alpha) / math.comb(n_boot, alpha)


def run(args):
    rows = []
    for trial in range(args.trials):
        net = s.Network(args.nodes, args.boot, seed=args.seed + trial)
        net.bootstrap_all()
        for captured in range(args.boot + 1):
            net.adversarial = set(net.bootstrap[:captured])


            rng = random.Random(args.seed + 10 ** 6 + 31 * trial + captured)
            hits = 0
            for _ in range(args.lookups):
                joiner = s.node_id(rng.randbytes(32))
                assert joiner not in net.tables
                net.tables[joiner] = s.Table(joiner, net.k)
                net.alive.add(joiner)

                seeds = rng.sample(net.bootstrap, net.alpha)
                for b in seeds:
                    net.tables[joiner].see(b, net.is_alive)
                _, _, _, contacted = net.lookup(
                    joiner, s.node_id(rng.randbytes(32)), learn=False)
                if contacted and all(c in net.adversarial for c in contacted):
                    hits += 1
                del net.tables[joiner]
                net.alive.discard(joiner)
            rows.append({
                "trial": trial,
                "bootstrap_size": args.boot,
                "captured_bootstrap": captured,
                "measured_capture": round(hits / args.lookups, 4),
                "analytic_capture": round(analytic(captured, args.boot, net.alpha), 4),
            })
            print(f"  trial {trial} {captured}/{args.boot}: measured "
                  f"{hits/args.lookups:.3f} analytic "
                  f"{analytic(captured, args.boot, net.alpha):.3f}")
    return rows


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--nodes", type=int, default=2000)
    p.add_argument("--boot", type=int, default=8)
    p.add_argument("--trials", type=int, default=3)
    p.add_argument("--lookups", type=int, default=200)
    p.add_argument("--seed", type=int, default=20260728)
    args = p.parse_args()
    rows = run(args)
    os.makedirs(RESULTS, exist_ok=True)
    path = os.path.join(RESULTS, "sim_bootstrap_random.csv")
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("wrote", path)


if __name__ == "__main__":
    main()
