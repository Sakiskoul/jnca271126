import csv
import os
import random

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")
ALPHA = 3


def one(b, c, d, placement, policy, rng):
    order = list(range(b))
    captured = set(range(c)) if placement == "first" else set(rng.sample(order, c))
    offline = {i for i in order if i not in captured and rng.random() < d}
    if policy == "retained":
        live_honest = [i for i in order if i not in captured and i not in offline]


        return int(not live_honest), -(-len(offline) // ALPHA), b
    if policy == "random":
        rng.shuffle(order)
    answered, timeouts, contacted = [], 0, 0
    for i in order:
        contacted += 1
        if i in offline:
            timeouts += 1
            continue
        answered.append(i)
        if len(answered) == ALPHA:
            break
    capture = int(len(answered) > 0 and all(i in captured for i in answered))

    return capture, -(-timeouts // ALPHA), contacted


def main(trials=20000, seed=20261123):
    rng = random.Random(seed)
    rows = []
    for b in (8, 20):
        for d in (0.0, 0.25, 0.5):
            for placement in ("first", "random"):
                for policy in ("sequential", "random", "retained"):
                    for c in range(b + 1):
                        caps, waits, sizes = 0, 0, 0
                        for _ in range(trials):
                            cap, wait, size = one(b, c, d, placement, policy, rng)
                            caps += cap
                            waits += wait
                            sizes += size
                        rows.append(dict(boot=b, offline_frac=d, placement=placement,
                                         policy=policy, captured=c, trials=trials,
                                         capture_prob=round(caps / trials, 4),
                                         mean_timeout_rounds=round(waits / trials, 3),
                                         mean_contacted=round(sizes / trials, 2)))
    with open(os.path.join(RESULTS, "bootstrap_policy.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        if r["boot"] == 8 and r["captured"] in (3, 4, 6, 7, 8) and r["placement"] == "first":
            print(r)


if __name__ == "__main__":
    main()
