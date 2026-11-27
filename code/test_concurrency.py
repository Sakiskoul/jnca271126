import random
import threading
import time

from hermes_state import (REVISED, Announcement, BucketTable, Entry,
                          PromotionMachine, Responder)

SELF = 0x5A << 248
ID = (0x3C << 248) | 77
EP10, EP11, EP12 = "10.0.0.1:30303", "10.0.1.1:30303", "10.0.2.1:30303"
ROUND_RULE = dict(REVISED, fresh_install=False, clear_rule="all", stmt_once=False)


def prefix24(endpoint):
    return endpoint.rsplit(".", 1)[0]


def ids_in_bucket(table, bucket, count, rng, exclude=()):
    out = []
    d = table.min_distance + 1 + bucket
    while len(out) < count:
        x = SELF ^ ((1 << (d - 1)) | rng.getrandbits(d - 1))
        if table.bucket_of(x) == bucket and x not in exclude and x not in out:
            out.append(x)
    return out


def machine(cfg=REVISED, table=True, budget=16, **kw):
    t = None
    if table:
        t = BucketTable(SELF, k=4, replacements=3, fail_limit=2,
                        bucket_prefix_limit=None, table_prefix_limit=None,
                        prefix_of=prefix24, **kw)
    m = PromotionMachine(budget=budget, table=t, **cfg)
    return m, t


def test_late_lookup_verification_does_not_roll_back():
    for cfg, table in ((REVISED, True), (REVISED, False)):
        m, _ = machine(cfg, table=table)
        m.install(Entry(ID, EP10, 10))
        m.begin_period()
        assert m.on_hint(ID, EP12, 12, "b")
        m.run_promotions({ID: Responder(Announcement(ID, EP12, 12))})
        assert m.entries[ID].seq == 12
        assert m.install_verified(ID, EP11, 11) == "stale"
        assert (m.entries[ID].endpoint, m.entries[ID].seq) == (EP12, 12)
        assert m.check_invariant()

    for table in (True, False):
        m, _ = machine(ROUND_RULE, table=table)
        m.install(Entry(ID, EP10, 10))
        m.begin_period()
        m.on_hint(ID, EP12, 12, "b")
        m.run_promotions({ID: Responder(Announcement(ID, EP12, 12))})
        m.install_verified(ID, EP11, 11)
        assert (m.entries[ID].endpoint, m.entries[ID].seq) == (EP11, 11)

def test_concurrent_round_both_orders():
    for first in ("a", "b"):
        m, _ = machine(REVISED)
        m.install(Entry(ID, EP10, 10))
        holder = {"ann": Announcement(ID, EP11, 11)}
        order = ["a", "b"] if first == "a" else ["b", "a"]
        stmts = {"a": (EP11, 11), "b": (EP12, 12)}
        for s in order:
            assert m.on_hint(ID, stmts[s][0], stmts[s][1], s)
        moved = threading.Event()
        def exchange(cand):
            if cand.seq == 12:
                moved.wait(5)
            ok = (cand.node_id, cand.endpoint, cand.seq) == (
                holder["ann"].node_id, holder["ann"].endpoint, holder["ann"].seq)
            if cand.seq == 11:
                holder["ann"] = Announcement(ID, EP12, 12)
                moved.set()
            return ok

        seen = []
        m.begin_period()
        m.run_promotions(exchange=exchange, concurrency=4)
        seen.append(m.entries[ID].seq)
        assert (m.entries[ID].endpoint, m.entries[ID].seq) == (EP12, 12), first
        assert m.stats.promotions_succeeded == 2 or m.stats.table_stale == 0
        assert m.check_invariant()


def test_replacement_list_keeps_the_newest():
    rng = random.Random(3)
    m, table = machine(REVISED)
    full = ids_in_bucket(table, 16, 5, rng)
    for i, x in enumerate(full[:4]):
        m.install(Entry(x, "10.%d.0.1:1" % i, 1))
    x = full[4]
    assert m.install_verified(x, "10.9.0.1:1", 5) == "replacement"
    assert m.install_verified(x, "10.8.0.1:1", 4) == "stale"
    assert table.waiting(x).seq == 5
    assert m.install_verified(x, "10.7.0.1:1", 6) == "replacement"
    assert table.waiting(x).seq == 6 and len(table.repl[16]) == 1
    assert m.check_invariant()


def test_clear_keeps_newer_candidates():
    outcome = {}
    for name, cfg in (("revised", REVISED), ("round rule", ROUND_RULE)):
        m, _ = machine(cfg, budget=1)
        m.install(Entry(ID, EP10, 10))
        assert m.on_hint(ID, EP11, 11, "a")
        assert m.on_hint(ID, EP12, 12, "b")
        holder = {ID: Responder(Announcement(ID, EP11, 11))}
        m.begin_period()
        m.run_promotions(holder)
        assert m.entries[ID].seq == 11
        still = m._find(ID, EP12, 12, "b") is not None

        holder[ID] = Responder(Announcement(ID, EP12, 12))
        m.expire()
        m.begin_period()
        m.run_promotions(holder)
        outcome[name] = (still, m.entries[ID].seq)
        assert m.check_invariant()
    assert outcome["revised"] == (True, 12), outcome
    assert outcome["round rule"] == (False, 11), outcome

def test_clear_scope_direct():
    m, _ = machine(REVISED)
    m.install(Entry(ID, EP10, 10))
    m.on_hint(ID, EP11, 11, "a")
    m.on_hint(ID, EP11, 11, "c")
    m.on_hint(ID, EP12, 12, "b")
    m.install_verified(ID, EP11, 11)
    left = sorted((c.seq, c.source) for c in m.cands.get(ID, []))
    assert left == [(12, "b")], left
    m2, _ = machine(ROUND_RULE)
    m2.install(Entry(ID, EP10, 10))
    m2.on_hint(ID, EP11, 11, "a")
    m2.on_hint(ID, EP12, 12, "b")
    m2.install_verified(ID, EP11, 11)
    assert not m2.cands.get(ID)
    assert m.check_invariant() and m2.check_invariant()


def silent_world(cfg, classes=16, budget=16, w=16, delay=0.0):
    m, _ = machine(cfg, budget=budget)
    m.install(Entry(ID, EP10, 10))
    for s in range(classes):
        assert m.on_hint(ID, EP11, 11, "adv-%d" % s)

    def exchange(cand):
        if delay:
            time.sleep(delay)
        return False
    m.begin_period()
    t0 = time.perf_counter()
    m.run_promotions(exchange=exchange, concurrency=w)
    return m, time.perf_counter() - t0


def test_shared_silent_statement_costs_one_round():
    m, wall = silent_world(REVISED, delay=0.05)
    assert m.stats.promotions_attempted == 1
    assert m.rounds_this_period == 1 and wall < 0.5

    assert len(m.cands[ID]) == 15
    assert sum(1 for key in m.neg if key[:3] == (ID, EP11, 11)) == 1
    old, wall_old = silent_world(ROUND_RULE, delay=0.05)
    assert old.stats.promotions_attempted == 16
    assert old.rounds_this_period == 16 and wall_old > 0.75

def test_rounds_bounded_and_full():
    rng = random.Random(9)
    for trial in range(300):
        budget = rng.choice([4, 8, 16, 32])
        w = rng.choice([1, 2, 4, 8, 16])
        m, _ = machine(REVISED, table=False, budget=budget)
        statements = [(rng.getrandbits(64), "ep-%d" % rng.randrange(4), 1 + rng.randrange(3))
                      for _ in range(rng.randrange(1, 40))]
        honest = {s[0]: Responder(Announcement(*s)) for s in statements if rng.random() < 0.3}
        sizes = []
        for period in range(6):
            m.begin_period()
            for _ in range(rng.randrange(0, 60)):
                s = rng.choice(statements)
                m.on_hint(s[0], s[1], s[2], "c-%d" % rng.randrange(12))
            exchange = m.modelled_exchange(honest, lambda nid, ep: True)
            batches = []
            picker = m.make_picker()
            for _ in range(m.max_rounds(w)):
                batch = m.form_round(picker, w)
                if not batch:
                    break
                batches.append(len(batch))
                m.finish_round(batch, [exchange(c) for c in batch])
            assert len(batches) <= -(-budget // w), (trial, batches)
            assert all(b == w for b in batches[:-1]), (trial, batches)

            if sum(batches) < budget:
                assert m.form_round(m.make_picker(), w) == []
            m.expire()
            sizes.append(sum(batches))
            assert m.check_invariant()


def starvation(policy, periods=200):
    rng = random.Random(4)
    m, table = machine(REVISED, budget=64, check_policy=policy)
    resp = {}
    buckets = [16, 15, 14, 13, 10]
    members = {}
    for b in buckets:
        members[b] = ids_in_bucket(table, b, 4, rng)
        for i, x in enumerate(members[b]):
            ep = "10.%d.%d.1:1" % (b, i)
            resp[x] = Responder(Announcement(x, ep, 1))
            m.install(Entry(x, ep, 1))
    gone = members[10][0]
    used = set(x for v in members.values() for x in v)
    live = m.modelled_liveness(resp, reachable=lambda nid, ep: nid != gone)
    first_check = None
    removed_at = None
    for t in range(periods):
        m.begin_period()
        for b in buckets[:4]:
            x = ids_in_bucket(table, b, 1, rng, exclude=used)[0]
            used.add(x)
            ep = "10.%d.%d.2:1" % (b, t % 250)
            resp[x] = Responder(Announcement(x, ep, 1))
            m.on_hint(x, ep, 1, "mint-%d-%d" % (b, t))
        m.run_promotions(resp)
        for nid, outcome in m.run_maintenance(live, budget=4):
            if nid == gone and first_check is None:
                first_check = t
        if gone not in m.entries and removed_at is None:
            removed_at = t
        m.expire()
        assert m.check_invariant()
    return first_check, removed_at, len(m.entries)


def test_pending_checks_cannot_starve_the_sweep():
    first_old, removed_old = starvation("pending-first")[:2]
    assert first_old is None and removed_old is None
    first_new, removed_new, size = starvation("reserved-sweep")
    share = BucketTable.sweep_share(4)
    bound = -(-size // share) + 1
    assert first_new is not None and first_new <= bound, (first_new, bound)
    assert removed_new is not None and removed_new <= 2 * bound + 1


def test_sweep_gap_bound():
    rng = random.Random(12)
    m, table = machine(REVISED, budget=64)
    resp = {}
    used = set()
    for b in range(17):
        for i, x in enumerate(ids_in_bucket(table, b, 4, rng)):
            ep = "10.%d.%d.1:1" % (b, i)
            resp[x] = Responder(Announcement(x, ep, 1))
            m.install(Entry(x, ep, 1))
            used.add(x)
    live = m.modelled_liveness(resp)
    last = {x: 0 for x in m.entries}
    worst = 0
    budget = 4
    share = BucketTable.sweep_share(budget)
    for t in range(1, 300):
        m.begin_period()
        for b in rng.sample(range(17), 6):
            x = ids_in_bucket(table, b, 1, rng, exclude=used)[0]
            used.add(x)
            ep = "10.%d.%d.%d:1" % (b, t % 250, 3)
            resp[x] = Responder(Announcement(x, ep, 1))
            m.on_hint(x, ep, 1, "m-%d-%d" % (b, t))
        m.run_promotions(resp)
        for nid, outcome in m.run_maintenance(live, budget=budget):
            worst = max(worst, t - last.get(nid, t))
            last[nid] = t
        for x in m.entries:
            last.setdefault(x, t)
        m.expire()
    size = len(m.entries)
    assert worst <= -(-size // share), (worst, size, share)

def test_superseded_check_is_discarded():
    m, table = machine(REVISED)
    m.install(Entry(ID, EP10, 10))
    resp = {ID: Responder(Announcement(ID, EP11, 11))}
    m.on_hint(ID, EP11, 11, "a")
    m.begin_period()

    def check(entry):
        time.sleep(0.05)
        return None

    outcomes = m.run_period(m.modelled_exchange(resp, lambda nid, ep: True),
                            check=check, concurrency=4, maint_budget=1)
    assert outcomes == [(ID, "superseded")], outcomes
    assert m.entries[ID].endpoint == EP11 and m.entries[ID].fails == 0
    assert m.stats.liveness_failures == 0 and m.check_invariant()


def test_period_with_maintenance_takes_one_timeout():
    m, table = machine(REVISED, budget=16)
    rng = random.Random(5)
    for b, x in enumerate(ids_in_bucket(table, 16, 4, rng)):
        m.install(Entry(x, "10.1.%d.1:1" % b, 1))
    for s in range(16):
        m.on_hint(rng.getrandbits(255), "10.9.9.%d:1" % s, 1, "adv-%d" % s)
    tau = 0.2

    def silent(_):
        time.sleep(tau)
        return False

    def silent_check(_):
        time.sleep(tau)
        return None
    m.begin_period()
    t0 = time.perf_counter()
    m.run_period(silent, check=silent_check, concurrency=16, maint_budget=4)
    wall = time.perf_counter() - t0
    assert m.stats.promotions_attempted == 16 and m.stats.liveness_checks == 4
    assert wall < 1.6 * tau, wall


CASES = [
    test_late_lookup_verification_does_not_roll_back,
    test_concurrent_round_both_orders,
    test_replacement_list_keeps_the_newest,
    test_clear_keeps_newer_candidates,
    test_clear_scope_direct,
    test_shared_silent_statement_costs_one_round,
    test_rounds_bounded_and_full,
    test_pending_checks_cannot_starve_the_sweep,
    test_sweep_gap_bound,
    test_superseded_check_is_discarded,
    test_period_with_maintenance_takes_one_timeout,
]

def main():
    for case in CASES:
        case()
        print("  pass  %s" % case.__name__)
    print("%d of %d concurrency checks pass" % (len(CASES), len(CASES)))


if __name__ == "__main__":
    main()
