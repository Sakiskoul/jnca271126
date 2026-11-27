import csv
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
    fig, ax = plt.subplots(figsize=(fs.COLUMN, 2.35))
    styles = {"submitted": (fs.ACCENT, "o"), "native": (fs.WARN, "s")}
    for name in ("submitted", "native"):
        sel = [r for r in rows if r["calibration"] == name and r["h"] <= 12]
        if not sel:
            continue
        col, mk = styles[name]
        hs = [r["h"] for r in sel]
        ax.semilogy(hs, [r["theta_L"] for r in sel], marker=mk, ms=3, lw=0.9,
                    color=col, label=r"$\theta_L$, %s" % name)
        ax.semilogy(hs, [r["theta_W"] for r in sel], marker=mk, ms=3, lw=0.9,
                    ls="--", color=col, mfc="white", label=r"$\theta_W$, %s" % name)
    for th, lab in ((10, r"$\theta=10$"), (3.5, r"$\theta=3.5$")):
        ax.axhline(th, color=fs.MUTED, lw=0.6, ls=":")
        ax.text(12.2, th, lab, va="center", fontsize=6.5, color="#555555")
    ax.set_xlabel("Merkle height $h$ (updates $U=2^h$)")
    ax.set_ylabel(r"critical threshold $\theta$")
    ax.set_xlim(-0.3, 13.8)
    fs.despine(ax)
    fs.grid(ax, axis="y")
    ax.legend(loc="upper left", ncol=1, handlelength=2.2)
    os.makedirs(FIGURES, exist_ok=True)
    fig.savefig(os.path.join(FIGURES, "fig_frontier_sensitivity.pdf"))
    print("wrote figures/fig_frontier_sensitivity.pdf")


if __name__ == "__main__":
    main()
