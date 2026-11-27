import csv
import json
import os
import statistics as st
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "..", "results")
DEFAULT_RUNS = 5


def one_run():
    code = (
        "import json, measure_records as m;"
        "rows = [m.classical_verify_cost()] + [m.verify_cost(s) for s in m.TIMED];"
        "print('@@' + json.dumps({r['scheme']: r['verify_us_median'] for r in rows}))"
    )
    out = subprocess.run([sys.executable, "-c", code], cwd=HERE,
                         capture_output=True, text=True, check=True).stdout
    line = [l for l in out.splitlines() if l.startswith("@@")][-1]
    return json.loads(line[2:])


def main():
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_RUNS
    os.makedirs(RESULTS, exist_ok=True)

    samples = []
    for i in range(runs):
        print("run %d of %d ..." % (i + 1, runs), flush=True)
        samples.append(one_run())

    baseline = "secp256k1-ecdsa (v4)"
    schemes = list(samples[0])
    rows = []
    for s in schemes:
        per_run = [r[s] for r in samples]
        ratios = [r[s] / r[baseline] for r in samples]
        rows.append({
            "scheme": s,
            "runs": runs,
            "us_median_of_medians": round(st.median(per_run), 1),
            "us_min": round(min(per_run), 1),
            "us_max": round(max(per_run), 1),
            "us_spread_pct": round(100 * (max(per_run) - min(per_run))
                                   / st.median(per_run), 1),
            "ratio_median": round(st.median(ratios), 3),
            "ratio_min": round(min(ratios), 3),
            "ratio_max": round(max(ratios), 3),
        })

    path = os.path.join(RESULTS, "verify_stability.csv")
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print("\n%-28s %10s %14s %16s" % ("scheme", "median us", "spread", "ratio to v4"))
    for r in rows:
        print("%-28s %10.1f %13.0f%% %7.3f [%.3f, %.3f]"
              % (r["scheme"], r["us_median_of_medians"], r["us_spread_pct"],
                 r["ratio_median"], r["ratio_min"], r["ratio_max"]))
    print("\nwritten to", os.path.relpath(path, HERE))
    worst = max(rows, key=lambda r: r["us_spread_pct"])
    print("widest absolute spread: %s at %.0f%% of its median"
          % (worst["scheme"], worst["us_spread_pct"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
