import csv
import math
import os
import random
import statistics as st
import sys

from scipy.stats import wilcoxon, norm

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")


def hodges_lehmann(d, alpha=0.05):
    n = len(d)
    walsh = sorted((d[i] + d[j]) / 2 for i in range(n) for j in range(i, n))
    m = len(walsh)
    est = st.median(walsh)


    z = norm.ppf(1 - alpha / 2)
    mean = n * (n + 1) / 4
    sd = math.sqrt(n * (n + 1) * (2 * n + 1) / 24)
    k = int(math.floor(mean - z * sd - 0.5))
    k = max(k, 0)
    return est, walsh[k], walsh[m - 1 - k]


def rank_biserial(d):
    nz = [x for x in d if x != 0]
    ranks = sorted(range(len(nz)), key=lambda i: abs(nz[i]))
    r = [0.0] * len(nz)
    i = 0
    while i < len(ranks):
        j = i
        while j + 1 < len(ranks) and abs(nz[ranks[j + 1]]) == abs(nz[ranks[i]]):
            j += 1
        avg = (i + j) / 2 + 1
        for k in range(i, j + 1):
            r[ranks[k]] = avg
        i = j + 1
    wp = sum(rk for rk, x in zip(r, nz) if x > 0)
    wm = sum(rk for rk, x in zip(r, nz) if x < 0)
    return (wp - wm) / (wp + wm) if wp + wm else 0.0


def ratio_ci(a, b, reps=4000, seed=20261123):
    rng = random.Random(seed)
    n = len(a)
    out = []
    for _ in range(reps):
        idx = [rng.randrange(n) for _ in range(n)]
        out.append(st.median(a[i] for i in idx) / st.median(b[i] for i in idx))
    out.sort()
    return out[int(0.025 * reps)], out[int(0.975 * reps)]


def load(path):
    rows = list(csv.DictReader(open(path)))
    by = {}
    for r in rows:
        if r.get("verified") not in ("1", 1) or r.get("error"):
            continue
        by.setdefault((r["workload"], r["scheme"]), {})[int(r["trial"])] = r
    return by


def main():
    path = sys.argv[1]
    label = sys.argv[2] if len(sys.argv) > 2 else os.path.splitext(
        os.path.basename(path))[0]
    by = load(path)
    out = []
    comparisons = []
    for workload in sorted({w for w, _ in by}):
        schemes = sorted(s for w, s in by if w == workload)
        hermes = [s for s in schemes if s.startswith("hermes")]
        base = [s for s in schemes if not s.startswith("hermes")]
        for h in hermes:
            for b in base:
                comparisons.append((workload, h, b))
    for workload, h, b in comparisons:
        H, B = by[(workload, h)], by[(workload, b)]
        trials = sorted(set(H) & set(B))
        th = [float(H[t]["elapsed_ms"]) for t in trials]
        tb = [float(B[t]["elapsed_ms"]) for t in trials]
        d = [x - y for x, y in zip(th, tb)]
        stat, p = wilcoxon(th, tb, alternative="two-sided", zero_method="wilcox")
        est, lo, hi = hodges_lehmann(d)
        rlo, rhi = ratio_ci(th, tb)
        bytes_h = {int(H[t]["bytes_up"]) + int(H[t]["bytes_down"]) +
                   int(H[t]["stream_up"]) + int(H[t]["stream_down"]) for t in trials}
        bytes_b = {int(B[t]["bytes_up"]) + int(B[t]["bytes_down"]) +
                   int(B[t]["stream_up"]) + int(B[t]["stream_down"]) for t in trials}
        out.append(dict(
            workload=workload, hermes=h, baseline=b, pairs=len(trials),
            hermes_median_ms=round(st.median(th), 3),
            baseline_median_ms=round(st.median(tb), 3),
            hl_diff_ms=round(est, 3), hl_ci95_lo=round(lo, 3), hl_ci95_hi=round(hi, 3),
            ratio_of_medians=round(st.median(th) / st.median(tb), 3),
            ratio_ci95_lo=round(rlo, 3), ratio_ci95_hi=round(rhi, 3),
            wilcoxon_W=stat, p_value="%.3g" % p,
            rank_biserial=round(rank_biserial(d), 3),
            hermes_bytes=("/".join(str(x) for x in sorted(bytes_h))),
            baseline_bytes=("/".join(str(x) for x in sorted(bytes_b))),
            bytes_deterministic=int(len(bytes_h) == 1 and len(bytes_b) == 1)))
    dst = os.path.join(RESULTS, "paired_stats_%s.csv" % label)
    with open(dst, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader()
        w.writerows(out)
    for r in out:
        print("%-7s %-11s vs %-9s n=%d  HL %+.3f ms [%+.3f, %+.3f]  ratio %.2f [%.2f, %.2f]  p=%s  r=%+.2f" % (
            r["workload"], r["hermes"], r["baseline"], r["pairs"], r["hl_diff_ms"],
            r["hl_ci95_lo"], r["hl_ci95_hi"], r["ratio_of_medians"], r["ratio_ci95_lo"],
            r["ratio_ci95_hi"], r["p_value"], r["rank_biserial"]))
    print("wrote", os.path.normpath(dst))


if __name__ == "__main__":
    main()
