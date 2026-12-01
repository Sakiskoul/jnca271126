import base64
import collections
import csv
import ipaddress
import json
import os
import statistics as st
import sys

import enr
import rlp_codec as rlp
from nodes_message import message_size
from real_enrs import parse

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
RESULTS = os.path.join(ROOT, "results")
FIGURES = os.path.join(ROOT, "figures")
CAP = enr.MAX_RECORD_SIZE
PAYLOAD = 1193


def budget(seq, pairs):
    stripped = {k: v for k, v in pairs.items() if k != b"secp256k1"}
    stripped[b"pqalg"] = b"ML-DSA-44"
    lo, hi = 0, 4096
    while lo < hi:
        mid = (lo + hi + 1) // 2
        trial = dict(stripped)
        trial[b"pqpk"] = b"\x00" * (mid // 2)
        if enr.Record(seq, trial, b"\x00" * (mid - mid // 2)).size() <= CAP:
            lo = mid
        else:
            hi = mid - 1
    return lo


def substituted(seq, pairs, name, pk, sig):
    new = {k: v for k, v in pairs.items() if k != b"secp256k1"}
    new[b"pqalg"] = name.encode()
    new[b"pqpk"] = b"\x00" * pk
    return enr.Record(seq, new, b"\x00" * sig).size()


def hermes_hint(seq, pairs):
    new = {k: v for k, v in pairs.items() if k not in (b"secp256k1",)}
    new[b"id"] = b"hpq"
    new[b"nid"] = b"\x00" * 32
    return enr.Record(seq, new, b"").size()


def per_payload(size):
    m = 0
    while message_size(size, m + 1) <= PAYLOAD:
        m += 1
    return m


def schemes():
    out = []
    with open(os.path.join(RESULTS, "record_sizes.csv")) as f:
        for r in csv.DictReader(f):
            out.append((r["scheme"], int(r["pk_bytes"]), int(r["sig_bytes"])))
    out += [("SQIsign-2.0-lvl1", 65, 148), ("SQIsign-3.0-lvl1", 83, 200)]
    return out


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        RESULTS, "crawl", "mainnet_discv5_nodes.json")
    with open(path) as f:
        nodes = json.load(f)
    recs = []
    for nid, entry in nodes.items():
        text = entry.get("record")
        if not text or not text.startswith("enr:"):
            continue
        try:
            raw, sig, seq, pairs = parse(text)
        except Exception:
            continue
        layer = ("consensus" if b"eth2" in pairs else
                 "execution" if b"eth" in pairs else "other")
        ip4 = pairs.get(b"ip")
        recs.append(dict(size=len(raw), seq=seq, pairs=pairs, layer=layer,
                         ip4=ipaddress.IPv4Address(ip4) if ip4 and len(ip4) == 4 else None,
                         has_ip6=b"ip6" in pairs, scheme=pairs.get(b"id", b"")))
    n = len(recs)
    sizes = [r["size"] for r in recs]
    budgets = [budget(r["seq"], r["pairs"]) for r in recs]
    hints = [hermes_hint(r["seq"], r["pairs"]) for r in recs]
    summary = dict(
        crawler="go-ethereum v1.17.10 devp2p discv5 crawl, 45 min, 2026-11-23",
        records=n,
        layers=dict(collections.Counter(r["layer"] for r in recs)),
        identity_schemes=dict(collections.Counter(r["scheme"].decode(errors="replace")
                                                  for r in recs)),
        size_min=min(sizes), size_median=st.median(sizes),
        size_p90=sorted(sizes)[int(0.9 * (n - 1))], size_max=max(sizes),
        size_median_by_layer={l: st.median([r["size"] for r in recs if r["layer"] == l])
                              for l in ("execution", "consensus", "other")
                              if any(r["layer"] == l for r in recs)},
        pq_budget_min=min(budgets), pq_budget_median=st.median(budgets),
        pq_budget_p10=sorted(budgets)[int(0.1 * (n - 1))],
        pq_budget_max=max(budgets),
        hermes_hint_min=min(hints), hermes_hint_median=st.median(hints),
        hermes_hint_max=max(hints),
        records_per_payload_deployed_median=st.median(per_payload(s) for s in sizes),
        hints_per_payload_median=st.median(per_payload(h) for h in hints),
        with_ipv6=sum(r["has_ip6"] for r in recs),
        seq_time_like=sum(1 for r in recs if r["seq"] > 10 ** 12),
        seq_median=st.median(r["seq"] for r in recs),
    )
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, "crawl_summary.json"), "w") as f:
        json.dump(summary, f, indent=2, default=str)
    with open(os.path.join(RESULTS, "crawl_sizes.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["layer", "record_bytes", "pq_budget_bytes", "hermes_hint_bytes",
                    "records_per_payload", "hints_per_payload", "seq_time_like"])
        for r, b, h in zip(recs, budgets, hints):
            w.writerow([r["layer"], r["size"], b, h, per_payload(r["size"]),
                        per_payload(h), int(r["seq"] > 10 ** 12)])
    fit_rows = []
    for name, pk, sig in schemes():
        ok = sum(1 for r in recs if substituted(r["seq"], r["pairs"], name, pk, sig) <= CAP)
        fit_rows.append(dict(scheme=name, pk_bytes=pk, sig_bytes=sig,
                             records_fitting=ok, fraction=round(ok / n, 4)))
    with open(os.path.join(RESULTS, "crawl_scheme_fit.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(fit_rows[0].keys()))
        w.writeheader()
        w.writerows(fit_rows)
    v4 = [r["ip4"] for r in recs if r["ip4"] is not None and r["ip4"].is_global]
    prow = []
    for p in (16, 20, 24, 28, 32):
        groups = collections.Counter(int(ip) >> (32 - p) for ip in v4)
        shared = sum(c for c in groups.values() if c > 1)
        sizes_g = sorted(groups.values())
        prow.append(dict(prefix=p, addresses=len(v4), classes=len(groups),
                         nodes_per_class_median=st.median(sizes_g),
                         nodes_per_class_max=sizes_g[-1],
                         frac_nodes_sharing=round(shared / len(v4), 4),
                         classes_with_ge_8=sum(1 for c in sizes_g if c >= 8)))
    with open(os.path.join(RESULTS, "crawl_prefixes.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(prow[0].keys()))
        w.writeheader()
        w.writerows(prow)
    print(json.dumps(summary, indent=1, default=str))
    for r in prow:
        print(r)
    fits = [r for r in fit_rows if r["records_fitting"]]
    print("schemes fitting at least one crawled record:", [(r["scheme"], r["fraction"]) for r in fits])
    plot(recs, budgets, hints)


def plot(recs, budgets, hints):
    import figstyle as fs
    import matplotlib.pyplot as plt
    fs.use()
    fig, ax = plt.subplots(figsize=(fs.COLUMN, fs.SINGLE_HEIGHT))
    bins = range(60, 320, 5)
    for layer, col in (("execution", fs.ACCENT), ("consensus", fs.WARN), ("other", fs.MUTED)):
        xs = [r["size"] for r in recs if r["layer"] == layer]
        if xs:
            ax.hist(xs, bins=bins, histtype="step", lw=0.9, color=col,
                    label="%s records (%d)" % (layer, len(xs)))
    ax.hist(hints, bins=bins, histtype="stepfilled", alpha=0.35, color=fs.ACCENT,
            label="HERMES-PQ hint, same fields")
    ax.axvline(CAP, color=fs.INK, lw=0.7, ls="--")
    ax.text(CAP - 3, ax.get_ylim()[1] * 0.92, "cap 300 B", ha="right", fontsize=6.5)
    ax.set_xlabel("encoded record size (bytes)")
    ax.set_ylabel("records")
    fs.despine(ax)
    ax.legend(loc="upper right", bbox_to_anchor=(1.0, 0.86))
    fig.tight_layout(pad=0.3)
    os.makedirs(FIGURES, exist_ok=True)
    fig.savefig(os.path.join(FIGURES, "fig_crawl_sizes.pdf"), metadata=fs.PDF_METADATA)
    print("wrote figures/fig_crawl_sizes.pdf")


def plot_from_csv():
    with open(os.path.join(RESULTS, "crawl_sizes.csv")) as f:
        rows = list(csv.DictReader(f))
    recs = [dict(size=int(r["record_bytes"]), layer=r["layer"]) for r in rows]
    hints = [int(r["hermes_hint_bytes"]) for r in rows]
    plot(recs, None, hints)


if __name__ == "__main__":
    if "--plot-only" in sys.argv:
        plot_from_csv()
    else:
        main()
