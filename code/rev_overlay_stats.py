import csv
import glob
import io
import json
import math
import os
import statistics as st

from scipy.stats import t as student_t
from scipy.stats import wilcoxon

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
R = os.path.join(ROOT, "results")


def load(stem):
    rows = []
    for p in sorted(glob.glob(os.path.join(R, "overlay_rev", stem + "_*.csv"))):
        with io.open(p, encoding="utf-8") as f:
            rows.extend(csv.DictReader(f))
    return rows


def mean_ci(xs):
    xs = [float(x) for x in xs]
    n = len(xs)
    m = st.mean(xs)
    if n < 2:
        return m, m, m, n
    h = student_t.ppf(0.975, n - 1) * st.stdev(xs) / math.sqrt(n)
    return m, m - h, m + h, n


def rank_biserial(d):
    nz = [x for x in d if x != 0]
    if not nz:
        return 0.0
    order = sorted(range(len(nz)), key=lambda i: abs(nz[i]))
    ranks = [0.0] * len(nz)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and abs(nz[order[j + 1]]) == abs(nz[order[i]]):
            j += 1
        for k in range(i, j + 1):
            ranks[order[k]] = (i + j) / 2 + 1
        i = j + 1
    wp = sum(r for r, x in zip(ranks, nz) if x > 0)
    wm = sum(r for r, x in zip(ranks, nz) if x < 0)
    return (wp - wm) / (wp + wm)


def main():
    out = {}
    e1 = load("sim_budget_sweep")
    if e1:
        fams = sorted(set(r["family"] for r in e1))
        out["families"] = len(fams)
        out["trials_per_family"] = len(set((r["family"], r["trial"]) for r in e1)) // len(fams)
        out["trials"] = len(set((r["family"], r["trial"]) for r in e1))
        by = {}
        for r in e1:
            by.setdefault(float(r["budget_fraction"]), []).append(r)
        sweep = {}
        for f, rs in sorted(by.items()):
            row = {}
            for col in ("rec_captured_fraction", "mint_captured_fraction",
                        "rec_lookup_capture", "mint_lookup_capture"):
                m, lo, hi, n = mean_ci(r[col] for r in rs)
                row[col] = dict(mean=m, lo=lo, hi=hi, n=n)
            d = [float(r["rec_captured_fraction"]) - float(r["mint_captured_fraction"])
                 for r in rs]
            m, lo, hi, n = mean_ci(d)
            row["diff"] = dict(mean=m, lo=lo, hi=hi, n=n,
                               positive=sum(1 for x in d if x > 0))
            if any(x != 0 for x in d):
                w = wilcoxon(d)
                row["diff"]["wilcoxon_p"] = float(w.pvalue)
            row["diff"]["rank_biserial"] = rank_biserial(d)
            sweep[str(f)] = row
        out["sweep"] = sweep
        out["table_mean"] = st.mean(float(r["table_size"]) for r in e1
                                    if r["budget_fraction"] == "0.5")
        out["disclosure_queries"] = mean_ci(r["rec_disclosure_queries"] for r in e1
                                            if r["budget_fraction"] == "0.5")[:3]
    e4 = load("sim_capacity")
    if e4:
        cap = {}
        for c in sorted(set(r["capacity"] for r in e4), key=int):
            m, lo, hi, n = mean_ci(r["mean_rounds"] for r in e4 if r["capacity"] == c)
            cap[c] = dict(mean=m, lo=lo, hi=hi, n=n,
                          predicted=float([r for r in e4 if r["capacity"] == c][0]
                                          ["predicted_rounds"]))
        out["capacity"] = cap
    e5 = load("sim_convergence")
    if e5:
        conv = {}
        for c in ("1", "16"):
            for L in ("5", "30"):
                sel = [r["table_size"] for r in e5 if r["capacity"] == c and r["lookups"] == L]
                if sel:
                    m, lo, hi, n = mean_ci(sel)
                    conv["%s_%s" % (c, L)] = dict(mean=m, lo=lo, hi=hi, n=n)
        out["convergence"] = conv
    e3 = load("sim_bootstrap")
    if e3:
        boot = {}
        for c in sorted(set(r["captured_bootstrap"] for r in e3), key=int):
            sel = [float(r["joiner_lookup_capture"]) for r in e3
                   if r["captured_bootstrap"] == c]
            boot[c] = dict(mean=st.mean(sel), trials=len(sel),
                           all_captured=sum(1 for x in sel if x >= 1.0),
                           none_captured=sum(1 for x in sel if x == 0.0))
        out["bootstrap"] = boot
    with open(os.path.join(R, "overlay_rev_summary.json"), "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps({k: v for k, v in out.items() if k not in ("sweep",)}, indent=1)[:3000])
    if "sweep" in out:
        for f, row in out["sweep"].items():
            print(f, {k: round(v["mean"], 3) for k, v in row.items()},
                  "p=%.2g r=%.2f pos=%d" % (row["diff"].get("wilcoxon_p", float("nan")),
                                            row["diff"]["rank_biserial"],
                                            row["diff"]["positive"]))


if __name__ == "__main__":
    main()
