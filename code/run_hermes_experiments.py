import csv
import math
import os
import random
import statistics as st

from hermes_state import (MAX_SEQ, Announcement, Candidate, Entry,
                          PromotionMachine, Responder)

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")

TABLE_SIZE = 64
PERIODS = 20
BUDGET = 16


def seed_table(m, n):
    for i in range(n):
        m.install(Entry(i, "honest-ep-%d" % i, 1))


def honest_world(target, endpoint, seq):
    return {target: Responder(Announcement(target, endpoint, seq))}


def h1_deletion(trials=10, seed=20260729):
    rows = []
    for variant, evict in (("first form", True), ("corrected", False)):
        for trial in range(trials):
            rng = random.Random(seed + trial)
            m = PromotionMachine(budget=BUDGET, evict_on_failure=evict, rng=rng)
            seed_table(m, TABLE_SIZE)
            start = len(m.entries)
            for period in range(PERIODS):
                m.begin_period()
                for nid in list(m.entries.keys()):
                    m.on_hint(nid, "adv-%d-%d" % (period, nid),
                              seq=10 ** 6 + period, source="adv")
                m.run_promotions(responders={})
                m.expire()
            rows.append({
                "variant": variant, "trial": trial, "table_start": start,
                "table_end": len(m.entries),
                "deleted_fraction": round((start - len(m.entries)) / start, 4),
                "evicted_without_auth": m.stats.entries_evicted_without_auth,
            })
    return rows


def _flood_and_honest(m, target, honest_ep, seq, adv_sources, period,
                      spread=True):
    for s in range(adv_sources):
        for j in range(4):
            m.on_hint(target, "adv-%d-%d-%d" % (period, s, j),
                      seq=10 ** 6 + period, source="adv-%d" % s)
        if spread:
            for other in range(1, TABLE_SIZE):
                m.on_hint(other, "fl-%d-%d-%d" % (period, s, other),
                          seq=10 ** 6 + period, source="adv-%d" % s)
    return m.on_hint(target, honest_ep, seq=seq, source="honest", honest=True)

def h2_liveness(trials=30, seed=20260729):
    rows = []
    variants = (("first-come slots, arrival order", False, "arrival"),
                ("source-fair slots, arrival order", True, "arrival"),
                ("source-fair slots, round-robin", True, "source-rr"))
    for label, fair, sched in variants:
        for adv_sources in (1, 4, 16):
            for trial in range(trials):
                rng = random.Random(seed + 977 * trial + 31 * adv_sources
                                    + int(fair) + 7 * len(sched))
                m = PromotionMachine(budget=BUDGET, cand_slots=4,
                                     quota_per_source=2, fair_slots=fair,
                                     schedule=sched, rng=rng)
                seed_table(m, TABLE_SIZE)
                target, honest_ep, seq = 0, "honest-new-ep", 10 ** 6 + 50
                resp = honest_world(target, honest_ep, seq)
                promoted_at = None
                for period in range(PERIODS):
                    m.begin_period()
                    _flood_and_honest(m, target, honest_ep, seq, adv_sources,
                                      period)
                    m.run_promotions(resp)
                    m.expire()
                    e = m.entries.get(target)
                    if e and e.endpoint == honest_ep:
                        promoted_at = period + 1
                        break
                rows.append({"scheduling": label, "adv_sources": adv_sources,
                             "trial": trial,
                             "promoted": int(promoted_at is not None),
                             "periods_to_promote": promoted_at or ""})
    return rows


def h3_admission(trials=40, seed=20260729):
    rows = []
    c, gamma, cmax = 4, 2, 64
    for reserve in (0.0, 0.25):
        for adv_sources in (1, 2, 4, 8, 16, 32):
            for trial in range(trials):
                rng = random.Random(seed + 613 * trial + adv_sources)
                m = PromotionMachine(budget=BUDGET, cand_slots=c,
                                     quota_per_source=gamma,
                                     global_cands=cmax, global_per_source=cmax,
                                     reserve_frac=reserve, reserve_low_water=2,
                                     schedule="source-rr", rng=rng)
                seed_table(m, TABLE_SIZE)
                target, honest_ep, seq = 0, "honest-new-ep", 10 ** 6 + 50
                resp = honest_world(target, honest_ep, seq)
                admitted, promoted = False, False
                for period in range(PERIODS):
                    m.begin_period()
                    if _flood_and_honest(m, target, honest_ep, seq,
                                         adv_sources, period):
                        admitted = True
                    m.run_promotions(resp)
                    m.expire()
                    e = m.entries.get(target)
                    if e and e.endpoint == honest_ep:
                        promoted = True
                        break
                rows.append({"reserve_frac": reserve,
                             "adv_sources": adv_sources, "trial": trial,
                             "admitted": int(admitted),
                             "promoted": int(promoted)})
    return rows


def h4_scheduling_bound(trials=15, seed=20260729, displace="recent"):
    rows = []
    for adv_sources in (2, 8, 32):
        for budget in (4, 16):
            for gper in (8, 32):
                for ttl in (2, 8):
                    for trial in range(trials):
                        rng = random.Random(seed + 17 * trial + adv_sources
                                            + budget + gper + ttl)
                        m = PromotionMachine(budget=budget, cand_slots=4,
                                             quota_per_source=2,
                                             global_cands=256,
                                             global_per_source=gper,
                                             cand_ttl=ttl, reserve_frac=0.25,
                                             schedule="source-rr",
                                             displace=displace, rng=rng)
                        seed_table(m, TABLE_SIZE)
                        target, honest_ep = 0, "honest-new-ep"
                        seq = 10 ** 6 + 50
                        resp = honest_world(target, honest_ep, seq)
                        admitted_at, promoted_at, mbar = None, None, 0
                        for period in range(PERIODS):
                            m.begin_period()
                            if _flood_and_honest(m, target, honest_ep, seq,
                                                 adv_sources, period) \
                                    and admitted_at is None:
                                admitted_at = period
                            mbar = max(mbar, m.active_sources())
                            m.run_promotions(resp)
                            m.expire()
                            e = m.entries.get(target)
                            if e and e.endpoint == honest_ep:
                                promoted_at = period
                                break
                        if admitted_at is None or promoted_at is None:
                            delay, bound, ok = "", "", ""
                        else:
                            delay = promoted_at - admitted_at + 1
                            bound = math.ceil(mbar / budget)
                            ok = int(delay <= bound)
                        rows.append({
                            "adv_sources": adv_sources, "budget": budget,
                            "global_per_source": gper, "cand_ttl": ttl,
                            "trial": trial, "mbar": mbar,
                            "delay_periods": delay, "predicted_bound": bound,
                            "within_bound": ok,
                            "ttl_sufficient": int(ttl > (bound if bound else 0)),
                        })
    return rows


def h5_chosen_statement(trials=200, seed=20260729):
    rows = []
    rng = random.Random(seed)
    target = 7
    authorised = Announcement(target, "honest-ep-7", 42)
    for guarded in (False, True):
        responder = Responder(authorised, channel_bound=True)
        for trial in range(trials):
            attack = rng.choice(["max-seq", "wrong-endpoint"])
            if attack == "max-seq":
                cand = Candidate(target, authorised.endpoint, MAX_SEQ, "adv", 0)
            else:
                cand = Candidate(target, "adv-ep", authorised.seq, "adv", 0)
            if guarded:
                signed = responder.authorise_and_prove(
                    cand, channel_ok=True) is not None
            else:
                signed = True
            rows.append({"responder": "authorising" if guarded else "unguarded",
                         "attack": attack, "trial": trial,
                         "signed": int(signed)})
    return rows


def write(rows, name):
    os.makedirs(RESULTS, exist_ok=True)
    path = os.path.join(RESULTS, name)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("wrote", os.path.relpath(path, os.path.dirname(__file__)))


def main():
    print("H1 unauthenticated deletion")
    d = h1_deletion(); write(d, "hermes_deletion.csv")
    for v in ("first form", "corrected"):
        sel = [r for r in d if r["variant"] == v]
        print(f"  {v:<12} deleted {st.mean(r['deleted_fraction'] for r in sel):.1%}"
              f", {st.mean(r['evicted_without_auth'] for r in sel):.1f} evicted")

    print("\nH2 scheduling under flooding")
    l = h2_liveness(); write(l, "hermes_liveness.csv")
    g = {}
    for r in l:
        g.setdefault((r["scheduling"], r["adv_sources"]), []).append(r)
    for (s, n), rs in sorted(g.items()):
        print(f"  {s:<34}{n:>4}{st.mean(r['promoted'] for r in rs):>8.0%}")

    print("\nH3 admission under global saturation")
    a = h3_admission(); write(a, "hermes_admission.csv")
    g = {}
    for r in a:
        g.setdefault((r["reserve_frac"], r["adv_sources"]), []).append(r)
    for (res, n), rs in sorted(g.items()):
        print(f"  reserve {res:.2f}  m_s={n:<3}"
              f" admitted {st.mean(r['admitted'] for r in rs):>4.0%}"
              f" promoted {st.mean(r['promoted'] for r in rs):>4.0%}")

    print("\nH4 scheduling bound")
    s4 = h4_scheduling_bound(); write(s4, "hermes_schedbound.csv")
    done = [r for r in s4 if r["within_bound"] != ""]
    holds = [r for r in done if r["ttl_sufficient"] == 1]
    short = [r for r in done if r["ttl_sufficient"] == 0]
    print(f"  promoted runs {len(done)} of {len(s4)}")
    if holds:
        print(f"  lifetime sufficient: {sum(r['within_bound'] for r in holds)}"
              f"/{len(holds)} within the predicted bound")
    if short:
        print(f"  lifetime too short : {sum(r['within_bound'] for r in short)}"
              f"/{len(short)} within the predicted bound")
    never = [r for r in s4 if r["within_bound"] == ""]
    print(f"  never promoted     : {len(never)} runs")

    print("\nH5 chosen-statement resistance")
    c5 = h5_chosen_statement(); write(c5, "hermes_chosen.csv")
    g = {}
    for r in c5:
        g.setdefault((r["responder"], r["attack"]), []).append(r)
    for (who, atk), rs in sorted(g.items()):
        print(f"  {who:<12}{atk:<16} signed {st.mean(r['signed'] for r in rs):>5.0%}")


if __name__ == "__main__":
    main()
