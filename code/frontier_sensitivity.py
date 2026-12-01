import csv
import sys
import json
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
RESULTS = os.path.join(ROOT, "results")
FIGURES = os.path.join(ROOT, "figures")
THETAS = (1.0, 3.5, 10.0, 20.0, 100.0, 1000.0)


def frontier_rows():
    best = {}
    with open(os.path.join(RESULTS, "hbs_frontier.csv")) as f:
        for r in csv.DictReader(f):
            if r["fits_budget"] != "1":
                continue
            h = int(r["tree_height"])
            e = int(r["log2_w"])
            if h not in best or e < best[h][0]:
                best[h] = (e, int(r["verify_hashes_lower"]),
                           int(r["verify_hashes_worst"]), int(r["payload_bytes"]))
    return best


def calibrations():
    out = {}
    with open(os.path.join(RESULTS, "hash_calibration.json")) as f:
        hc = json.load(f)
    stab = {}
    with open(os.path.join(RESULTS, "verify_stability.csv")) as f:
        for r in csv.DictReader(f):
            stab[r["scheme"]] = r
    s = stab["secp256k1-ecdsa (v4)"]
    keys = list(s.keys())

    med, lo, hi = float(s[keys[2]]), float(s[keys[3]]), float(s[keys[4]])
    out["submitted"] = dict(t0_us=med, t0_lo=lo, t0_hi=hi, th_ns=hc["hash_ns"],
                            th_lo=hc["hash_ns"], th_hi=hc["hash_ns_slowest"])
    path = os.path.join(RESULTS, "native_calibration.json")
    if os.path.exists(path):
        with open(path) as f:
            nc = json.load(f)
        out["native"] = dict(t0_us=nc["t0_us_median"], t0_lo=nc["t0_us_min"],
                             t0_hi=nc["t0_us_max"], th_ns=nc["t_hash_ns_median"],
                             th_lo=nc["t_hash_ns_min"], th_hi=nc["t_hash_ns_max"])
    return out


def verdict(L, W, K):
    if W <= K:
        return "feasible"
    if L > K:
        return "excluded"
    return "undetermined"


def main():
    best = frontier_rows()
    cals = calibrations()
    rows = []
    for name, c in cals.items():
        ratio = c["t0_us"] * 1000.0 / c["th_ns"]

        r_max = c["t0_hi"] * 1000.0 / c["th_lo"]
        r_min = c["t0_lo"] * 1000.0 / c["th_hi"]
        for h in sorted(best):
            e, L, W, size = best[h]
            row = dict(calibration=name, h=h, updates=2 ** h, log2_w=e,
                       payload_bytes=size, L=L, W=W,
                       t0_over_thash=round(ratio, 1),
                       theta_L=L / ratio, theta_W=W / ratio,
                       theta_L_spread_lo=L / r_max, theta_L_spread_hi=L / r_min)
            for th in THETAS:
                row["verdict_theta_%g" % th] = verdict(L, W, th * ratio)
            row["verdict_theta10_spread"] = "/".join(sorted({
                verdict(L, W, 10 * r_min), verdict(L, W, 10 * ratio),
                verdict(L, W, 10 * r_max)}))
            row["kind"] = ("structural" if L / r_max > 1000 else
                           "calibration-sensitive")
            rows.append(row)
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, "frontier_sensitivity.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        for r in rows:
            w.writerow({k: (("%.4g" % v) if isinstance(v, float) else v)
                        for k, v in r.items()})
    for r in rows:
        print("%-9s h=%2d theta_L=%-10.3g theta_W=%-10.3g theta=10: %-12s spread %-24s %s" % (
            r["calibration"], r["h"], r["theta_L"], r["theta_W"],
            r["verdict_theta_10"], r["verdict_theta10_spread"], r["kind"]))
    plot(rows)


def plot(rows):
    import figstyle as fs
    import matplotlib.pyplot as plt
    fs.use()
    fig, (ax, az) = plt.subplots(2, 1, figsize=(fs.COLUMN, 3.55),
                                 gridspec_kw=dict(height_ratios=(1.0, 1.0), hspace=0.42))
    styles = {"submitted": (fs.ACCENT, "o"), "native": (fs.WARN, "s")}
    for a, hmax in ((ax, 12), (az, 6)):
        for name in ("submitted", "native"):
            sel = [r for r in rows if r["calibration"] == name and r["h"] <= hmax]
            if not sel:
                continue
            col, mk = styles[name]
            hs = [r["h"] for r in sel]
            a.semilogy(hs, [r["theta_L"] for r in sel], marker=mk, ms=3, lw=0.9,
                       color=col, label=r"$\theta_L$, %s" % name)
            a.semilogy(hs, [r["theta_W"] for r in sel], marker=mk, ms=3, lw=0.9,
                       ls="--", color=col, mfc="white", label=r"$\theta_W$, %s" % name)
        xr = hmax + 0.2
        for th in (10, 3.5):
            a.axhline(th, color=fs.MUTED, lw=0.6, ls=":")
        if a is ax:
            a.text(xr, 12.0, r"$\theta=3.5, 10$", va="bottom", fontsize=6.5, color="#555555")
        else:
            for th, lab in ((10, r"$\theta=10$"), (3.5, r"$\theta=3.5$")):
                a.text(xr, th, lab, va="center", fontsize=6.5, color="#555555")
        a.set_xlabel("Merkle height $h$ (updates $U=2^h$)")
        a.set_ylabel(r"critical threshold $\theta$")
        fs.despine(a)
        fs.grid(a, axis="y")
    ax.set_xlim(-0.3, 13.8)
    az.set_xlim(-0.2, 7.4)
    az.set_xticks(range(0, 7))
    low = [min(r["theta_L"], r["theta_W"]) for r in rows if r["h"] <= 6]
    high = [max(r["theta_L"], r["theta_W"]) for r in rows if r["h"] <= 6]
    az.set_ylim(0.6 * min(low), 1.6 * max(high))
    ax.legend(loc="upper left", ncol=1, handlelength=2.2)
    for a, tag in ((ax, "(a)"), (az, "(b)")):
        a.text(-0.16, 1.02, tag, transform=a.transAxes, fontsize=8, va="bottom")
    os.makedirs(FIGURES, exist_ok=True)
    fig.savefig(os.path.join(FIGURES, "fig_frontier_sensitivity.pdf"),
                metadata=fs.PDF_METADATA)
    print("wrote figures/fig_frontier_sensitivity.pdf")


def plot_from_csv():
    with open(os.path.join(RESULTS, "frontier_sensitivity.csv")) as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        r["h"] = int(r["h"])
        r["theta_L"] = float(r["theta_L"])
        r["theta_W"] = float(r["theta_W"])
    plot(rows)


if __name__ == "__main__":
    if "--plot-only" in sys.argv:
        plot_from_csv()
    else:
        main()
