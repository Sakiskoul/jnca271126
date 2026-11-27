import argparse
import csv
import math
import os
import random
import statistics as st
import time
import zlib

from hermes_state import (REVISED, SUBMITTED, Announcement, BucketTable, Entry,
                          PromotionMachine, Responder)

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")
TABLE = 64
TARGET = 0
S_OLD = 1
S_NEW = 10 ** 6 + 50
EP_NEW = "honest-new-ep"
HORIZON = 40

DEFAULTS = dict(REVISED, budget=16)
SUBMITTED_CFG = dict(SUBMITTED, budget=16)

BIG = 10 ** 9


BASELINE = dict(DEFAULTS, cand_slots=None, quota_per_source=BIG, reserve_frac=0.0,
                schedule="fifo")

MACHINES = {
    "HERMES-PQ revised": DEFAULTS,
    "HERMES-PQ submitted": SUBMITTED_CFG,
    "minimal baseline": BASELINE,
}

ABLATIONS = {
    "HERMES-PQ revised": DEFAULTS,
    "- reserve": dict(DEFAULTS, reserve_frac=0.0),
    "- round-robin (FIFO)": dict(DEFAULTS, schedule="fifo"),
    "- per-class quota": dict(DEFAULTS, quota_per_source=BIG),
    "- failure cache": dict(DEFAULTS, neg_ttl=0),
    "- lifetime": dict(DEFAULTS, cand_ttl=BIG),
    "- revised duplicate rule": dict(DEFAULTS, dup_rule="endpoint", neg_scope="statement"),
    "+ shared capacity c=4 (submitted)": dict(DEFAULTS, cand_slots=4),
    "+ c=4 with age tie-break": dict(DEFAULTS, cand_slots=4, displace="age"),
    "minimal baseline": BASELINE,
    "baseline + reserve": dict(BASELINE, reserve_frac=0.25),
    "baseline + round-robin": dict(BASELINE, schedule="source-rr"),
    "baseline + reserve + round-robin": dict(BASELINE, reserve_frac=0.25,
                                             schedule="source-rr"),
}


def sseed(*parts):
    return zlib.crc32(repr(parts).encode())


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - r) / d, (c + r) / d)


def make(cfg, rng):
    return PromotionMachine(rng=rng, **cfg)


def install(m):
    for i in range(TABLE):
        m.install(Entry(i, "honest-ep-%d" % i, S_OLD))


def honest_hint():
    return (TARGET, EP_NEW, S_NEW, "honest", True)


def place(arrivals, item, rng, where="random"):
    if where == "last":
        arrivals.append(item)
    elif where == "first":
        arrivals.insert(0, item)
    else:
        arrivals.insert(rng.randrange(len(arrivals) + 1), item)
    return arrivals


def w_id_flood(period, p, rng):
    a = []
    for s in range(p["m_s"]):
        for j in range(4):
            a.append((TARGET, "adv-%d-%d-%d" % (period, s, j), S_NEW + 1 + period,
                      "adv-%d" % s, False))
    return place(a, honest_hint(), rng, p.get("where", "random"))
def w_spread_flood(period, p, rng):
    a = []
    for s in range(p["m_s"]):
        for j in range(4):
            a.append((TARGET, "adv-%d-%d-%d" % (period, s, j), S_NEW + 1 + period,
                      "adv-%d" % s, False))
        for other in range(1, TABLE):
            a.append((other, "fl-%d-%d-%d" % (period, s, other), S_NEW + 1 + period,
                      "adv-%d" % s, False))
    rng.shuffle(a)
    return place(a, honest_hint(), rng, p.get("where", "random"))


def w_same_endpoint(period, p, rng):
    a = [(TARGET, EP_NEW, S_NEW + 1 + period * p["m_s"] + s, "adv-%d" % s, False)
         for s in range(p["m_s"])]
    return place(a, honest_hint(), rng, "last")


def w_competing(period, p, rng):
    m_s = p["m_s"]
    tag = ("%d-" % period) if p.get("fresh") else ""
    before = [(TARGET, "cb-%d-%d" % (period, s), S_NEW + 1 + period,
               "adv-%s%d" % (tag, s), False) for s in range(min(3, m_s))]
    after = [(TARGET, "ca-%d-%d" % (period, s), S_NEW + 1 + period,
              "adv-%s%d" % (tag, s), False) for s in range(min(3, m_s), m_s)]
    return before + [honest_hint()] + after


WORKLOADS = {
    "id-flood": w_id_flood,
    "spread-flood": w_spread_flood,
    "same-endpoint": w_same_endpoint,
    "competing-reused": w_competing,
    "competing-fresh": lambda t, p, r: w_competing(t, dict(p, fresh=True), r),
}

def run_trial(cfg, workload, params, seed, horizon=HORIZON):
    rng = random.Random(seed)
    m = make(cfg, rng)
    install(m)
    resp = {TARGET: Responder(Announcement(TARGET, EP_NEW, S_NEW))}
    admitted_at, promoted_at, peak, honest_att = None, None, 0, 0
    t0 = time.perf_counter()
    hints = 0
    for period in range(horizon):
        m.begin_period()
        for nid, ep, seq, src, honest in WORKLOADS[workload](period, params, rng):
            hints += 1
            if m.on_hint(nid, ep, seq, src, honest=honest) and honest \
                    and admitted_at is None:
                admitted_at = period
        peak = max(peak, m.total_cands())
        before = m.stats.promotions_succeeded
        m.run_promotions(resp)
        m.expire()
        if m.entries[TARGET].endpoint == EP_NEW:
            promoted_at = period
            break
    elapsed = time.perf_counter() - t0
    return dict(admitted=int(admitted_at is not None),
                promoted=int(promoted_at is not None),
                delay=(promoted_at + 1) if promoted_at is not None else "",
                attempts=m.stats.promotions_attempted,
                forged_attempts=m.stats.promotions_attempted
                - m.stats.promotions_succeeded,
                peak_cands=peak, hints=hints,
                us_per_hint=round(1e6 * elapsed / max(hints, 1), 2))


def summarise(rows, keys):
    groups = {}
    for r in rows:
        groups.setdefault(tuple(r[k] for k in keys), []).append(r)
    out = []
    for k, rs in groups.items():
        n = len(rs)
        prom = sum(r["promoted"] for r in rs)
        adm = sum(r["admitted"] for r in rs)
        delays = [r["delay"] for r in rs if r["delay"] != ""]
        lo, hi = wilson(prom, n)
        d = dict(zip(keys, k))
        d.update(n=n, admitted_pct=round(100 * adm / n, 1),
                 promoted_pct=round(100 * prom / n, 1),
                 promoted_ci=f"[{100 * lo:.1f}, {100 * hi:.1f}]",
                 delay_median=st.median(delays) if delays else "",
                 delay_p95=sorted(delays)[int(0.95 * (len(delays) - 1))] if delays else "",
                 attempts_mean=round(st.mean(r["attempts"] for r in rs), 1),
                 forged_attempts_mean=round(st.mean(r["forged_attempts"] for r in rs), 1),
                 peak_cands_mean=round(st.mean(r["peak_cands"] for r in rs), 1),
                 us_per_hint=round(st.median(r["us_per_hint"] for r in rs), 2))
        out.append(d)
    return out


def write(rows, name):
    os.makedirs(RESULTS, exist_ok=True)
    path = os.path.join(RESULTS, name)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("wrote", os.path.normpath(path))


DUP_VARIANTS = {
    "submitted": SUBMITTED_CFG,
    "pair-cache": dict(SUBMITTED_CFG, neg_scope="pair"),
    "revised": DEFAULTS,
}


def r29_trial(cfg, pattern, moved, m_s, resend, seed, horizon=HORIZON,
              order="adversary-first"):
    rng = random.Random(seed)
    m = make(cfg, rng)
    ep_old = "stored-ep" if moved else EP_NEW
    for i in range(TABLE):
        m.install(Entry(i, ep_old if i == TARGET else "honest-ep-%d" % i, S_OLD))
    holder = Responder(Announcement(TARGET, ep_old, S_OLD))
    update_at = 3 if pattern == "pre-poison" else 0
    phase = rng.randrange(resend) if order == "random" else 0
    s_new = S_OLD + 1
    promoted_at = None
    forged = 0
    for period in range(horizon):
        m.begin_period()
        if period == update_at:
            holder.announcement = Announcement(TARGET, EP_NEW, s_new)
        arrivals = []
        if pattern == "shadow-once" and period == 0:
            arrivals += [(TARGET, EP_NEW, s_new + 1 + s, "adv-%d" % s)
                         for s in range(m_s)]
        elif pattern == "shadow-sustained":
            arrivals += [(TARGET, EP_NEW, s_new + 1 + period * m_s + s, "adv-%d" % s)
                         for s in range(m_s)]
        elif pattern == "pre-poison" and period < update_at:
            arrivals += [(TARGET, EP_NEW, s_new + j, "adv-%d" % (j % m_s))
                         for j in range(min(m_s, 2 * m_s))]
        forged += len(arrivals)
        if period >= update_at and (period - update_at - phase) % resend == 0:
            h = (TARGET, EP_NEW, s_new, "honest")
            if order == "random":
                arrivals.insert(rng.randrange(len(arrivals) + 1), h)
            else:
                arrivals.append(h)
        for nid, ep, seq, src in arrivals:
            m.on_hint(nid, ep, seq, src)
        m.run_promotions({TARGET: holder})
        m.expire()
        e = m.entries[TARGET]
        if (e.endpoint, e.seq) == (EP_NEW, s_new):
            promoted_at = period - update_at
            break
    return dict(promoted=int(promoted_at is not None),
                delay=(promoted_at + 1) if promoted_at is not None else "",
                attempts=m.stats.promotions_attempted, forged_hints=forged,
                refused_duplicate=m.stats.dropped_duplicate,
                refused_negative=m.stats.dropped_negative)


def exp_duplicate(trials):
    rows = []
    for variant, cfg in DUP_VARIANTS.items():
      for order in ("adversary-first", "random"):
        for pattern in ("shadow-once", "shadow-sustained", "pre-poison"):
            for moved in (True, False):
                for m_s in (1, 4, 16):
                    for resend in (1, 4):
                        prom, delays, att = 0, [], []
                        n_trials = 1 if order == "adversary-first" else trials
                        for t in range(n_trials):
                            r = r29_trial(cfg, pattern, moved, m_s, resend,
                                          seed=sseed(variant, pattern, moved, m_s, resend, t),
                                          order=order)
                            prom += r["promoted"]
                            if r["delay"] != "":
                                delays.append(r["delay"])
                            att.append(r["attempts"])
                        lo, hi = wilson(prom, n_trials)
                        rows.append(dict(
                            variant=variant, order=order, pattern=pattern,
                            endpoint="moved" if moved else "unchanged", m_s=m_s,
                            resend_every=resend, trials=n_trials,
                            promoted_pct=round(100 * prom / n_trials, 1),
                            ci95=f"[{100 * lo:.1f}, {100 * hi:.1f}]",
                            delay_median=st.median(delays) if delays else "",
                            delay_max=max(delays) if delays else "",
                            attempts_mean=round(st.mean(att), 1)))
    write(rows, "rev_duplicate.csv")
    return rows


def exp_compare(machines, name, trials, m_values=(1, 4, 16, 32)):
    raw = []
    for label, cfg in machines.items():
        for workload in WORKLOADS:
            for m_s in m_values:
                for t in range(trials):
                    r = run_trial(cfg, workload, {"m_s": m_s},
                                  seed=sseed(workload, m_s, t))
                    r.update(machine=label, workload=workload, m_s=m_s, trial=t)
                    raw.append(r)
    summary = summarise(raw, ["machine", "workload", "m_s"])
    write(summary, name)
    return summary


SWEEPS = {
    "quota_per_source": (1, 2, 4, 8),
    "global_cands": (64, 256, 1024),
    "global_per_source": (8, 32, 128),
    "reserve_frac": (0.0, 0.1, 0.25, 0.5),
    "reserve_low_water": (1, 2, 4, 8),
    "cand_ttl": (1, 2, 8, 32),
    "budget": (4, 16, 64),
    "neg_ttl": (0, 5, 20, 80),
}


def exp_sensitivity(trials):
    raw = []
    for param, values in SWEEPS.items():
        for v in values:
            cfg = dict(DEFAULTS)
            cfg[param] = v
            for workload in ("id-flood", "spread-flood", "same-endpoint",
                             "competing-reused"):
                for m_s in (4, 16):
                    for t in range(trials):
                        r = run_trial(cfg, workload, {"m_s": m_s},
                                      seed=sseed(workload, m_s, t))
                        r.update(param=param, value=v,
                                 default=int(DEFAULTS.get(param) == v),
                                 workload=workload, m_s=m_s)
                        raw.append(r)
    summary = summarise(raw, ["param", "value", "default", "workload", "m_s"])
    write(summary, "rev_sensitivity.csv")
    return summary


def prefix24(ep):
    return ep.split(":")[0].rsplit(".", 1)[0]


def exp_bucket(seeds, periods):
    rows = []
    configs = [

        ("no adversary, churn", 0, 0, 0.01),
        ("minting 16/period, 1 prefix, churn", 16, 1, 0.01),
        ("minting 16/period, 16 prefixes, churn", 16, 16, 0.01),
        ("minting 16/period, 16 prefixes, no churn", 16, 16, 0.0),
        ("minting 64/period, 64 prefixes, churn", 64, 64, 0.01),


        ("minting 16/period, 16 prefixes, high churn", 16, 16, 0.05),
    ]


    policies = (("direct", None, None), ("naive-lru", "naive-lru", "reserved-sweep"),
                ("revalidate-pending-first", "revalidate", "pending-first"),
                ("revalidate", "revalidate", "reserved-sweep"))
    for policy, table_policy, check_policy in policies:
        for label, mint, m_p, leave in configs:
            for seed in range(seeds):
                rng = random.Random(1000 + seed)
                self_id = rng.getrandbits(256)
                table = None
                if table_policy is not None:
                    table = BucketTable(self_id, k=16, n_buckets=17,
                                        replacements=10, fail_limit=3,
                                        bucket_prefix_limit=2,
                                        table_prefix_limit=10,
                                        prefix_of=prefix24, policy=table_policy,
                                        check_policy=check_policy)
                m = PromotionMachine(table=table, rng=rng,
                                     **dict(DEFAULTS, budget=32,
                                            global_cands=1024,
                                            global_per_source=256))
                resp = {}
                online = {}
                honest_ids = []
                serial = [0]
                def new_honest():
                    serial[0] += 1
                    x = rng.getrandbits(256)
                    ep = "10.%d.%d.%d:30303" % (serial[0] // 250 % 250,
                                                serial[0] % 250, 1 + rng.randrange(200))
                    resp[x] = Responder(Announcement(x, ep, 1))
                    online[x] = True
                    honest_ids.append(x)
                    return x, ep
                for _ in range(2000):
                    new_honest()
                adv = set()
                live_displaced = 0
                departed_at = {}
                removal_delays = []
                honest_hint_src = ["h-%d" % i for i in range(64)]
                check = m.modelled_liveness(resp, reachable=lambda nid, ep: online.get(nid, False))
                for period in range(periods):
                    m.begin_period()

                    if leave:
                        for x in list(honest_ids):
                            if online.get(x) and rng.random() < leave / 20:
                                online[x] = False
                                departed_at[x] = period
                        for _ in range(int(2000 * leave / 20)):
                            new_honest()

                    for _ in range(48):
                        x = rng.choice(honest_ids)
                        if not online[x]:
                            continue
                        a = resp[x].announcement
                        m.on_hint(x, a.endpoint, a.seq, rng.choice(honest_hint_src))

                    for j in range(mint):
                        x = rng.getrandbits(256)
                        pfx = rng.randrange(max(m_p, 1))
                        ep = "203.%d.%d.%d:30303" % (pfx // 250, pfx % 250,
                                                     1 + rng.randrange(250))
                        resp[x] = Responder(Announcement(x, ep, 1))
                        online[x] = True
                        adv.add(x)
                        m.on_hint(x, ep, 1, "adv-%d" % pfx)
                    before = {x for x in m.entries if online.get(x) and x not in adv}
                    dead_before = {x for x in m.entries if not online.get(x)}
                    m.run_promotions(resp)
                    if table is not None:
                        m.run_maintenance(check, budget=4)
                    m.expire()
                    after = set(m.entries)
                    live_displaced += len({x for x in before if x not in after
                                           and online.get(x)})
                    removal_delays += [period - departed_at[x] for x in dead_before
                                       if x not in after and x in departed_at]
                    if period % 25 == 24 or period == periods - 1:
                        n = len(m.entries)
                        n_adv = sum(1 for x in m.entries if x in adv)
                        n_dead = sum(1 for x in m.entries if not online.get(x))
                        ages = [period - departed_at[x] for x in m.entries
                                if not online.get(x) and x in departed_at]
                        if table is not None:
                            maxb = max((len(v) for v in table.members.values()), default=0)
                        else:
                            occ = {}
                            for x in m.entries:
                                d = (x ^ self_id).bit_length()
                                b = 0 if d <= 239 else d - 240
                                occ[b] = occ.get(b, 0) + 1
                            maxb = max(occ.values(), default=0)
                        rows.append(dict(policy=policy, config=label, seed=seed,
                                         period=period + 1, table=n,
                                         max_bucket=maxb, adversarial=n_adv,
                                         adversarial_frac=round(n_adv / n, 4) if n else 0,
                                         dead=n_dead,
                                         dead_max_age=max(ages, default=0),
                                         removed_departed=len(removal_delays),
                                         removal_delay_median=(st.median(removal_delays)
                                                               if removal_delays else ""),
                                         removal_delay_max=max(removal_delays, default=""),
                                         live_honest_displaced=live_displaced,
                                         liveness_checks=m.stats.liveness_checks,
                                         checks_pending=m.stats.checks_pending,
                                         checks_sweep=m.stats.checks_sweep,
                                         evicted_after_liveness=m.stats.evicted_after_liveness))
                        if table is not None:
                            assert table.check_bounds(m)
    write(rows, "rev_bucket.csv")
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    t = 20 if a.quick else 200
    todo = a.only.split(",") if a.only else ["dup", "baseline", "ablation",
                                             "sensitivity", "bucket"]
    if "dup" in todo:
        rows = exp_duplicate(t)
        for r in rows:
            if r["m_s"] == 4 and r["resend_every"] == 1 and r["endpoint"] == "moved":
                print("  %-10s %-15s %-16s promoted %5.1f%% %s delay %s max %s" % (
                    r["variant"], r["order"], r["pattern"], r["promoted_pct"],
                    r["ci95"], r["delay_median"], r["delay_max"]))
    if "baseline" in todo:
        for r in exp_compare(MACHINES, "rev_baseline.csv", t):
            print("  %-10s %-17s m_s=%-3d admitted %5.1f promoted %5.1f%% %s delay %s/%s us/hint %s" % (
                r["machine"], r["workload"], r["m_s"], r["admitted_pct"],
                r["promoted_pct"], r["promoted_ci"], r["delay_median"],
                r["delay_p95"], r["us_per_hint"]))
    if "ablation" in todo:
        exp_compare(ABLATIONS, "rev_ablation.csv", max(t // 2, 20), m_values=(4, 16))
    if "sensitivity" in todo:
        exp_sensitivity(max(t // 4, 20))
    if "bucket" in todo:
        exp_bucket(seeds=3 if a.quick else 5, periods=100 if a.quick else 300)


if __name__ == "__main__":
    main()
