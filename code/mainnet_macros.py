import argparse
import csv
import io
import json
import math
import os
import statistics as st

TABLE_IP_LIMIT = 10


def rows(path):
    with io.open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def victim_snapshots(path):
    snaps, livecnt = {}, {}
    for r in rows(path):
        t = int(r["t_s"])
        snaps.setdefault(t, {})[r["id"]] = (r["live"] == "1")
        if r["live"] == "1":
            livecnt[t] = livecnt.get(t, 0) + 1
    return snaps, livecnt


def analyse(d, offset):
    victim = os.path.join(d, "victim.csv")
    adv = os.path.join(d, "adv.csv")
    disc = os.path.join(d, "adv.csv.disclosed.csv")
    repl = os.path.join(d, "adv.csv.replace.csv")
    m = {}

    snaps, livecnt = victim_snapshots(victim)
    times = sorted(snaps)
    m["mn_live_med"] = int(st.median(list(livecnt.values()))) if livecnt else 0
    m["mn_live_max"] = max(livecnt.values()) if livecnt else 0

    ar = rows(adv)
    for r in ar:
        for k in ("t_s", "round", "requests", "rx_bytes", "tx_bytes", "disclosed_round",
                  "disclosed_union", "controlled_seen", "controlled_at_adv", "controlled_at_honest"):
            r[k] = int(r[k])
    adv_dur = ar[-1]["t_s"] if ar else 0
    m["mn_minutes"] = round(adv_dur / 60.0, 1)
    m["mn_rounds"] = len(ar)
    m["mn_req_per_round"] = int(st.median([r["requests"] / r["round"] for r in ar if r["round"]])) if ar else 0


    repl_start = next((r["t_s"] for r in ar if r["controlled_at_adv"] > 0), adv_dur)
    clean = [r for r in ar if r["t_s"] < repl_start]


    du = rows(disc)
    disclosed_first = {r["id"]: int(r["first_seen_s"]) for r in du}
    controlled_ids = {r["id"] for r in du if r["controlled"] == "true"}


    live_active = set()
    for t in times:
        if t >= offset:
            live_active |= {i for i, lv in snaps[t].items() if lv}
    disclosed_all = set(disclosed_first)
    inter = disclosed_all & live_active
    m["mn_live_active"] = len(live_active)
    m["mn_disclosed"] = len(disclosed_all)
    m["mn_complete_union"] = round(100.0 * len(inter) / max(1, len(live_active)), 1)


    inst = []
    for t in times:
        if t < offset:
            continue
        adv_t = t - offset
        if clean and adv_t > clean[-1]["t_s"]:
            break
        seen = {i for i, fs in disclosed_first.items() if fs <= adv_t}
        livenow = {i for i, lv in snaps[t].items() if lv}
        if livenow:
            inst.append(100.0 * len(seen & livenow) / len(livenow))
    m["mn_complete_inst_med"] = round(st.median(inst), 1) if inst else 0.0


    if len(ar) >= 2:
        dreq = ar[1]["requests"] - ar[0]["requests"]
        dtx = ar[1]["tx_bytes"] - ar[0]["tx_bytes"]
        drx = ar[1]["rx_bytes"] - ar[0]["rx_bytes"]
        m["mn_round_req"] = dreq
        m["mn_round_tx_b"] = dtx
        m["mn_round_rx_b"] = drx

    if clean:
        m["mn_clean_req"] = clean[-1]["requests"]
        m["mn_clean_tx_kb"] = round(clean[-1]["tx_bytes"] / 1024.0, 1)
        m["mn_clean_rx_kb"] = round(clean[-1]["rx_bytes"] / 1024.0, 1)
        m["mn_clean_min"] = round(clean[-1]["t_s"] / 60.0, 1)


    m["mn_disclosed_controlled"] = len(controlled_ids)
    m["mn_entered"] = max((r["controlled_seen"] for r in ar), default=0)
    m["mn_captured"] = max((r["controlled_at_adv"] for r in ar), default=0)

    tail = ar[max(0, len(ar) - max(1, len(ar) // 4)):]
    m["mn_persist"] = round(st.mean([r["controlled_at_adv"] for r in tail]), 1) if tail else 0
    m["mn_prefixes"] = math.ceil(m["mn_live_med"] / TABLE_IP_LIMIT) if m["mn_live_med"] else 0


    rl = rows(repl) if os.path.exists(repl) else []
    lat = [int(r["flipped_s"]) - int(r["started_s"]) for r in rl if r["flipped_s"]]
    m["mn_repl_n"] = len(lat)
    if lat:
        m["mn_repl_med"] = int(st.median(lat))
        m["mn_repl_max"] = int(max(lat))
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "results", "geth", "mainnet"))
    ap.add_argument("--offset", type=int, default=630,
                    help="victim-clock seconds at adversary start (gap + warmup)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    m = analyse(a.dir, a.offset)
    for k in sorted(m):
        print("%-22s %s" % (k, m[k]))
    if a.json:
        json.dump(m, open(os.path.join(a.dir, "_macros.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
