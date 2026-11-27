import random

from hermes_state import (Announcement, BucketTable, Entry, PromotionMachine,
                          Responder, log_distance)

SELF = 0x5A << 248


def ids_in_bucket(table, bucket, count, rng, exclude=()):
    out = []
    d = table.min_distance + 1 + bucket
    while len(out) < count:
        x = SELF ^ ((1 << (d - 1)) | rng.getrandbits(d - 1))
        if table.bucket_of(x) == bucket and x not in exclude and x not in out:
            out.append(x)
    return out


def prefix24(endpoint):
    return endpoint.rsplit(".", 1)[0]


def make(policy="revalidate", **kw):
    opts = dict(k=4, replacements=3, fail_limit=2, bucket_prefix_limit=None,
                table_prefix_limit=None, prefix_of=prefix24, policy=policy)
    opts.update(kw)
    table = BucketTable(SELF, **opts)
    m = PromotionMachine(budget=64, cand_slots=4, quota_per_source=4,
                         global_cands=512, global_per_source=512,
                         cand_ttl=50, table=table)
    return m, table


def promote_all(m, responders, rounds=3):
    for _ in range(rounds):
        m.begin_period()
        m.run_promotions(responders)
        m.expire()
        assert m.check_invariant()


def endpoint(i, net=None):
    net = (i // 200) if net is None else net
    return "10.%d.%d.%d:30303" % (net // 256, net % 256, i % 200 + 1)


def test_capacity_under_minted_flood():
    rng = random.Random(1)
    m, table = make()
    minted = ids_in_bucket(table, 16, 40, rng)
    resp = {}
    for i, x in enumerate(minted):
        ep = endpoint(i, net=i)
        resp[x] = Responder(Announcement(x, ep, 1))
        assert m.on_hint(x, ep, 1, "mint-%d" % i)
    promote_all(m, resp)
    assert len(table.members[16]) == table.k
    assert m.stats.table_replacement == len(minted) - table.k
    assert all(len(v) <= table.replacements_cap for v in table.repl.values())

    direct = PromotionMachine(budget=64, cand_slots=4, quota_per_source=4,
                              global_cands=512, global_per_source=512)
    for i, x in enumerate(minted):
        direct.on_hint(x, endpoint(i, net=i), 1, "mint-%d" % i)
    promote_all(direct, resp)
    same_bucket = sum(1 for x in direct.entries if table.bucket_of(x) == 16)
    assert same_bucket == len(minted) > table.k


def test_live_entries_never_displaced():
    rng = random.Random(2)
    m, table = make()
    honest = ids_in_bucket(table, 15, 4, rng)
    resp = {}
    for i, x in enumerate(honest):
        ep = endpoint(i, net=500 + i)
        resp[x] = Responder(Announcement(x, ep, 1))
        m.install(Entry(x, ep, 1))
    live = m.modelled_liveness(resp)
    minted = ids_in_bucket(table, 15, 60, rng, exclude=honest)
    for t, x in enumerate(minted):
        ep = endpoint(t, net=t)
        resp[x] = Responder(Announcement(x, ep, 1))
        m.on_hint(x, ep, 1, "mint-%d" % t)
        m.begin_period()
        m.run_promotions(resp)
        m.run_maintenance(live, budget=2)
        m.expire()
        assert m.check_invariant()
        assert set(table.members[15]) == set(honest)
    assert m.stats.evicted_after_liveness == 0
    assert m.stats.liveness_checks > 0


def test_eviction_needs_consecutive_failures():
    rng = random.Random(3)
    m, table = make(fail_limit=3)
    members = ids_in_bucket(table, 14, 4, rng)
    resp = {}
    for i, x in enumerate(members):
        ep = endpoint(i, net=600 + i)
        resp[x] = Responder(Announcement(x, ep, 1))
        m.install(Entry(x, ep, 1))
    newcomer = ids_in_bucket(table, 14, 1, rng, exclude=members)[0]
    resp[newcomer] = Responder(Announcement(newcomer, endpoint(9, net=9), 1))
    m.on_hint(newcomer, endpoint(9, net=9), 1, "n")
    promote_all(m, resp, rounds=1)
    assert newcomer not in m.entries and table.repl[14][-1].node_id == newcomer
    gone = members[0]
    down = {gone}
    live = m.modelled_liveness(resp, reachable=lambda nid, ep: nid not in down)
    outcomes = []
    for _ in range(10):
        m.begin_period()
        for nid, outcome in m.run_maintenance(live, budget=1):
            if nid == gone:
                outcomes.append(outcome)
        if gone not in m.entries:
            break
    assert outcomes == ["failed", "failed", "evicted"], outcomes
    assert newcomer in m.entries and m.stats.replacements_installed == 1
    assert m.check_invariant()


def test_intermittent_failures_reset():
    rng = random.Random(4)
    m, table = make(fail_limit=2)
    x = ids_in_bucket(table, 13, 1, rng)[0]
    ep = endpoint(1, net=700)
    resp = {x: Responder(Announcement(x, ep, 1))}
    m.install(Entry(x, ep, 1))
    flip = {"down": False}
    live = m.modelled_liveness(resp, reachable=lambda nid, e: not flip["down"])
    for t in range(20):
        flip["down"] = (t % 2 == 0)
        m.begin_period()
        m.run_maintenance(live, budget=1)
    assert x in m.entries and m.stats.liveness_failures == 10

def test_hints_never_remove():
    rng = random.Random(5)
    m, table = make()
    members = ids_in_bucket(table, 12, 4, rng)
    resp = {}
    for i, x in enumerate(members):
        ep = endpoint(i, net=800 + i)
        resp[x] = Responder(Announcement(x, ep, 1))
        m.install(Entry(x, ep, 1))
    before = {x: (e.endpoint, e.seq) for x, e in m.entries.items()}
    for t in range(30):
        for x in members:
            m.on_hint(x, "192.0.2.%d:1" % (t % 250 + 1), 10 + t, "adv-%d" % t)
        promote_all(m, resp, rounds=1)
    assert {x: (e.endpoint, e.seq) for x, e in m.entries.items()} == before
    assert m.stats.evicted_after_liveness == 0


def test_naive_lru_is_flushed():
    rng = random.Random(6)
    m, table = make(policy="naive-lru")
    honest = ids_in_bucket(table, 15, 4, rng)
    resp = {}
    for i, x in enumerate(honest):
        ep = endpoint(i, net=900 + i)
        resp[x] = Responder(Announcement(x, ep, 1))
        m.install(Entry(x, ep, 1))
    minted = ids_in_bucket(table, 15, 4, rng, exclude=honest)
    for t, x in enumerate(minted):
        ep = endpoint(t, net=t)
        resp[x] = Responder(Announcement(x, ep, 1))
        m.on_hint(x, ep, 1, "mint-%d" % t)
    promote_all(m, resp, rounds=1)
    assert not set(table.members[15]) & set(honest)
    assert m.stats.table_lru_evicted == 4


def test_prefix_limits():
    rng = random.Random(7)
    m, table = make(k=16, bucket_prefix_limit=2, table_prefix_limit=10)
    resp = {}
    count = 0
    for b in range(17):
        for x in ids_in_bucket(table, b, 6, rng):
            ep = "203.0.113.%d:30303" % (count % 250 + 1)
            count += 1
            resp[x] = Responder(Announcement(x, ep, 1))
            m.on_hint(x, ep, 1, "mint-%d" % count)
    promote_all(m, resp, rounds=4)
    assert len(m.entries) == 10
    assert all(len(v) <= 2 for v in table.members.values())
    assert m.stats.table_refused_prefix > 0
    assert m.check_invariant()

def test_update_in_place_and_liveness_sequence():
    rng = random.Random(8)
    m, table = make()
    members = ids_in_bucket(table, 11, 4, rng)
    resp = {}
    for i, x in enumerate(members):
        ep = endpoint(i, net=1000 + i)
        resp[x] = Responder(Announcement(x, ep, 1))
        m.install(Entry(x, ep, 1))
    x = members[0]
    ep2 = endpoint(0, net=1100)
    resp[x] = Responder(Announcement(x, ep2, 2))
    m.on_hint(x, ep2, 2, "honest")
    promote_all(m, resp, rounds=1)
    assert m.entries[x].endpoint == ep2 and len(table.members[11]) == 4
    assert m.stats.table_updated == 1
    resp[x] = Responder(Announcement(x, ep2, 5))
    m.begin_period()
    assert table.on_check(m, x, m.modelled_liveness(resp)(m.entries[x])) == "live"
    assert m.entries[x].seq == 5
    resp[x] = Responder(Announcement(x, endpoint(0, net=1200), 6))
    assert m.modelled_liveness(resp)(m.entries[x]) is None


def test_log_distance_geometry():
    t = BucketTable(SELF)
    assert t.bucket_of(SELF ^ 1) == 0
    assert t.bucket_of(SELF ^ (1 << 255)) == 16
    assert t.bucket_of(SELF ^ (1 << 239)) == 0
    assert t.bucket_of(SELF ^ (1 << 240)) == 1
    assert log_distance(SELF, SELF ^ (1 << 240)) == 241


def test_waiting_statement_is_not_promoted_again():
    rng = random.Random(11)
    m, table = make()
    ids = ids_in_bucket(table, 16, 5, rng)
    responders = {}
    for i, x in enumerate(ids):
        responders[x] = Responder(Announcement(x, endpoint(i), 1))
        m.on_hint(x, endpoint(i), 1, "src-%d" % i)
    promote_all(m, responders, rounds=2)
    waiting = [x for x in ids if x not in m.entries]
    assert len(waiting) == 1 and table.waiting(waiting[0]) is not None
    x = waiting[0]
    i = ids.index(x)
    before = m.stats.promotions_attempted
    assert not m.on_hint(x, endpoint(i), 1, "src-other")
    promote_all(m, responders, rounds=1)
    assert m.stats.promotions_attempted == before
    responders[x] = Responder(Announcement(x, endpoint(i), 2))
    assert m.on_hint(x, endpoint(i), 2, "src-other")

CASES = [
    test_capacity_under_minted_flood,
    test_live_entries_never_displaced,
    test_eviction_needs_consecutive_failures,
    test_intermittent_failures_reset,
    test_hints_never_remove,
    test_naive_lru_is_flushed,
    test_prefix_limits,
    test_update_in_place_and_liveness_sequence,
    test_log_distance_geometry,
    test_waiting_statement_is_not_promoted_again,
]


def main():
    for case in CASES:
        case()
        print("  pass  %s" % case.__name__)
    print("%d of %d bucket-table checks pass" % (len(CASES), len(CASES)))


if __name__ == "__main__":
    main()
