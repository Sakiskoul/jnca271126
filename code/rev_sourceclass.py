import collections
import csv
import ipaddress
import json
import os
import random
import statistics as st

from hermes_state import REVISED, Announcement, Entry, PromotionMachine, Responder
from real_enrs import parse

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
R = os.path.join(ROOT, "results")
PREFIXES = (16, 20, 24, 28, 32)
FAMILIES = {"ipv4": (b"ip", 4, ipaddress.IPv4Address, 32, PREFIXES),
            "ipv6": (b"ip6", 16, ipaddress.IPv6Address, 128, (32, 48, 56, 64, 128))}


def class_sizes(family="ipv4"):
    key, length, cls, bits, prefixes = FAMILIES[family]
    with open(os.path.join(R, "crawl", "mainnet_discv5_nodes.json")) as f:
        nodes = json.load(f)
    addrs = []
    for entry in nodes.values():
        try:
            _, _, _, pairs = parse(entry["record"])
        except Exception:
            continue
        ip = pairs.get(key)
        if ip and len(ip) == length:
            a = cls(ip)
            if a.is_global:
                addrs.append(int(a))
    out = {}
    for p in prefixes:
        c = collections.Counter(a >> (bits - p) for a in addrs)

        out[p] = sorted(c.values(), reverse=True)
    return out


def write_class_sizes(by_family):
    with open(os.path.join(R, "crawl_class_sizes.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["family", "prefix", "rank", "nodes"])
        for family, sizes_by_p in by_family.items():
            for p, sizes in sizes_by_p.items():
                for i, s in enumerate(sizes):
                    w.writerow([family, p, i, s])


def sharing(by_family, relayers=(1, 2, 4, 8)):
    rows = []
    for family, sizes_by_p in by_family.items():
        for p, sizes in sizes_by_p.items():
            n = sum(sizes)
            for r in relayers:
                rows.append(dict(family=family, prefix=p, nodes=n,
                                 classes=len(sizes), largest_class=sizes[0],
                                 relayers=r,
                                 p_all_in_one_class=sum((s / n) ** r for s in sizes),
                                 p_all_in_largest=(sizes[0] / n) ** r))
    with open(os.path.join(R, "crawl_class_sharing.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return rows

def population(sizes):
    label = []
    for cid, n in enumerate(sizes):
        label.extend([cid] * n)
    return label


def trial(label, n_classes, p, mode, m_s, seed, relayers=8, background=48, changes=4,
          horizon=20, outside=0):
    rng = random.Random(seed)
    m = PromotionMachine(budget=16, rng=rng, **REVISED)
    target, ep_new, s_new = 0, "honest-new", 10 ** 6
    for i in range(64):
        m.install(Entry(i, "ep-%d" % i, 1))
    resp = {target: Responder(Announcement(target, ep_new, s_new))}
    current = {i: 1 for i in range(1, 64)}
    for i in range(1, 64):
        resp[i] = Responder(Announcement(i, "ep-%d" % i, 1))
    big = "h0"
    if mode == "same-class":
        others = [x for x in range(len(label)) if label[x] != 0]
        relay_classes = [big] * (relayers - outside) + [
            "h%d" % label[rng.choice(others)] for _ in range(outside)]
    else:
        relay_nodes = [rng.randrange(len(label)) for _ in range(relayers)]
        relay_classes = ["h%d" % label[x] for x in relay_nodes]
    refused = 0
    offered = 0
    promoted_at = None
    for t in range(horizon):
        m.begin_period()
        arrivals = []
        for ident in rng.sample(range(1, 64), changes):
            current[ident] += 1
            resp[ident] = Responder(Announcement(ident, "ep-%d" % ident, current[ident]))
        for _ in range(background):
            node = rng.randrange(len(label))
            ident = rng.randrange(1, 64)
            arrivals.append((ident, "ep-%d" % ident, current[ident], "h%d" % label[node], True))
        for c in relay_classes:
            arrivals.append((target, ep_new, s_new, c, True))
        if mode == "multiplication":
            for s in range(m_s):
                cls = "adv-%d" % s
                arrivals.append((target, ep_new, s_new + 1 + t * m_s + s, cls, False))
                for other in range(1, 64):
                    arrivals.append((other, "fl-%d-%d" % (t, s), 10 ** 7 + t, cls, False))
        elif mode in ("colocated", "same-class"):
            for j in range(m_s):
                arrivals.append((target, ep_new, s_new + 1 + t * m_s + j, big, False))
                for other in range(1, 64):
                    arrivals.append((other, "fl-%d-%d" % (t, j), 10 ** 7 + t, big, False))
        rng.shuffle(arrivals)
        for nid, ep, seq, src, honest in arrivals:
            ok = m.on_hint(nid, ep, seq, src, honest=honest)
            if honest:
                offered += 1
                if not ok and not (nid in m.entries and seq <= m.entries[nid].seq) \
                        and not any(c.source == src and c.statement() == (nid, ep, seq)
                                    for c in m.cands.get(nid, [])):
                    refused += 1
        m.run_promotions(resp)
        m.expire()
        if promoted_at is None and m.entries[target].endpoint == ep_new:
            promoted_at = t + 1
    return promoted_at, refused / max(offered, 1)


MODES = (("aggregation", (0,), (0,)), ("multiplication", (1, 4, 16, 64), (0,)),
         ("colocated", (1, 4), (0,)), ("same-class", (1, 4), (0, 1, 2)))


def main(trials=100):
    by_family = {f: class_sizes(f) for f in FAMILIES}
    write_class_sizes(by_family)
    sharing(by_family)
    rows = []
    for family, sizes in by_family.items():
        for p in sizes:
            label = population(sizes[p])
            for mode, m_values, outs in MODES:
                for m_s in m_values:
                    for outside in outs:
                        delays, refused = [], []
                        prom = 0
                        for t in range(trials):
                            seed = 1000 * p + 17 * m_s + t
                            if family == "ipv6":
                                seed += 7 * 10 ** 6
                            if mode == "same-class":
                                seed += 10 ** 5 * (1 + outside)
                            d, r = trial(label, len(sizes[p]), p,
                                         mode if mode != "aggregation" else "none",
                                         m_s, seed=seed, outside=outside)
                            refused.append(r)
                            if d is not None:
                                prom += 1
                                delays.append(d)
                        rows.append(dict(family=family, prefix=p, classes=len(sizes[p]),
                                         largest_class=sizes[p][0],
                                         mode=mode, m_s=m_s, outside=outside,
                                         trials=trials,
                                         promoted_pct=round(100 * prom / trials, 1),
                                         delay_median=st.median(delays) if delays else "",
                                         delay_max=max(delays) if delays else "",
                                         honest_refused_pct=round(100 * st.mean(refused), 2)))
                        print(rows[-1], flush=True)
    with open(os.path.join(R, "rev_sourceclass.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
