import argparse
import csv
import gc
import math
import os
import platform
import random
import statistics as st
import sys
import time

from revision_statemachine import (ABLATIONS, EP_NEW, HORIZON, RESULTS, S_NEW,
                                   TARGET, WORKLOADS, Announcement, Responder,
                                   install, make, sseed)

WORKLOAD, M_S = "spread-flood", 16


def timed_trial(cfg, seed, horizon=HORIZON):
    rng = random.Random(seed)
    m = make(cfg, rng)
    install(m)
    resp = {TARGET: Responder(Announcement(TARGET, EP_NEW, S_NEW))}
    hints = adm_ns = work_ns = 0
    promoted = 0
    for period in range(horizon):
        m.begin_period()
        arrivals = WORKLOADS[WORKLOAD](period, {"m_s": M_S}, rng)
        t0 = time.perf_counter_ns()
        for nid, ep, seq, src, honest in arrivals:
            m.on_hint(nid, ep, seq, src, honest=honest)
        t1 = time.perf_counter_ns()
        m.run_promotions(resp)
        m.expire()
        t2 = time.perf_counter_ns()
        hints += len(arrivals)
        adm_ns += t1 - t0
        work_ns += t2 - t1
        if m.entries[TARGET].endpoint == EP_NEW:
            promoted = 1
            break
    return dict(hints=hints, periods=period + 1, promoted=promoted,
                admission_us_per_hint=adm_ns / 1000.0 / hints,
                period_work_us_per_hint=work_ns / 1000.0 / hints)


def median_interval(values, conf=0.95):
    v = sorted(values)
    n = len(v)
    pmf = [math.comb(n, i) / 2 ** n for i in range(n + 1)]
    best = (1, n)
    for j in range(1, n // 2 + 1):
        k = n + 1 - j
        cover = sum(pmf[j:k])
        if cover >= conf:
            best = (j, k)
        else:
            break
    return v[best[0] - 1], v[best[1] - 1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=100)
    ap.add_argument("--runs", type=int, default=5)
    a = ap.parse_args()
    variants = list(ABLATIONS.items())
    rows = []
    for run in range(a.runs):
        for t in range(a.trials):
            k = (t + run) % len(variants)
            order = variants[k:] + variants[:k]
            for label, cfg in order:
                gc.collect()
                r = timed_trial(cfg, sseed(WORKLOAD, M_S, t))
                r.update(machine=label, run=run, trial=t)
                rows.append(r)
        print("run %d done" % run, flush=True)
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, "rev_hint_cost.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["machine", "run", "trial", "hints", "periods",
                                          "promoted", "admission_us_per_hint",
                                          "period_work_us_per_hint"])
        w.writeheader()
        for r in rows:
            w.writerow({k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items()})
    summary = []
    base = {(r["run"], r["trial"]): r["admission_us_per_hint"] for r in rows
            if r["machine"] == "minimal baseline"}
    for label, _ in variants:
        rs = [r for r in rows if r["machine"] == label]
        adm = [r["admission_us_per_hint"] for r in rs]
        work = [r["period_work_us_per_hint"] for r in rs]
        lo, hi = median_interval(adm)
        per_run = [st.median(r["admission_us_per_hint"] for r in rs if r["run"] == k)
                   for k in range(a.runs)]
        ratio = [r["admission_us_per_hint"] / base[(r["run"], r["trial"])] for r in rs]
        rlo, rhi = median_interval(ratio)
        summary.append(dict(machine=label, workload=WORKLOAD, m_s=M_S, runs=a.runs,
                            trials=len(rs),
                            admission_us_median=round(st.median(adm), 2),
                            admission_us_ci="[%.2f, %.2f]" % (lo, hi),
                            run_median_min=round(min(per_run), 2),
                            run_median_max=round(max(per_run), 2),
                            ratio_to_baseline=round(st.median(ratio), 3),
                            ratio_ci="[%.3f, %.3f]" % (rlo, rhi),
                            period_work_us_median=round(st.median(work), 2),
                            hints_median=st.median(r["hints"] for r in rs),
                            promoted_pct=round(100 * sum(r["promoted"] for r in rs) / len(rs), 1),
                            host="%s, Python %s" % (platform.platform(), sys.version.split()[0])))
    with open(os.path.join(RESULTS, "rev_hint_cost_summary.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
        w.writeheader()
        w.writerows(summary)
    for s in summary:
        print("%-36s admission %6.2f us %s runs %.2f-%.2f ratio %.3f %s work %5.2f us promoted %s%%" % (
            s["machine"], s["admission_us_median"], s["admission_us_ci"],
            s["run_median_min"], s["run_median_max"], s["ratio_to_baseline"], s["ratio_ci"],
            s["period_work_us_median"], s["promoted_pct"]))


if __name__ == "__main__":
    main()
