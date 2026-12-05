from hermes_state import (REVISED, SHARED_SLOTS, Announcement, Entry, MAX_SEQ,
                          PromotionMachine, Responder)

VARIANTS = {
    "statement-cache": SHARED_SLOTS,
    "pair-cache": dict(SHARED_SLOTS, neg_scope="pair"),
    "revised": REVISED,
}

ID, EP_OLD, EP = 7, "198.51.100.7:30303", "203.0.113.9:30303"


def machine(variant, **kw):
    opts = dict(VARIANTS[variant])
    opts.update(budget=4, neg_ttl=6, cand_ttl=8, global_cands=64,
                global_per_source=32)
    opts.update(kw)
    m = PromotionMachine(**opts)
    return m


def period(m, responders):
    m.begin_period()
    m.run_promotions(responders)
    m.expire()
    assert m.check_invariant()


def shadow_case(variant):
    m = machine(variant)
    m.install(Entry(ID, EP_OLD, 10))
    resp = {ID: Responder(Announcement(ID, EP, 11))}
    forged = m.on_hint(ID, EP, 12, "attacker")
    honest = m.on_hint(ID, EP, 11, "honest")
    period(m, resp)
    return forged, honest, (m.entries[ID].endpoint, m.entries[ID].seq), m


def test_shadow_scenario():
    for variant in VARIANTS:
        forged, honest, state, m = shadow_case(variant)
        assert forged
        if variant == "revised":
            assert honest and state == (EP, 11), (variant, honest, state)
            assert m.negatively_cached(ID, EP, 12, "attacker")
            assert not m.negatively_cached(ID, EP, 11)
        else:
            assert not honest and state == (EP_OLD, 10), (variant, state)
            assert m.stats.dropped_duplicate == 1


def test_redelivery_after_failure():
    for variant in VARIANTS:
        _, _, _, m = shadow_case(variant)
        resp = {ID: Responder(Announcement(ID, EP, 11))}
        again = m.on_hint(ID, EP, 11, "honest")
        period(m, resp)
        state = (m.entries[ID].endpoint, m.entries[ID].seq)
        if variant == "pair-cache":
            assert not again and state == (EP_OLD, 10)
            assert m.stats.dropped_negative == 1
        else:
            assert state == (EP, 11), (variant, state)

def test_pre_poisoning():
    for variant in VARIANTS:
        m = machine(variant)
        m.install(Entry(ID, EP_OLD, 9))
        holder = Responder(Announcement(ID, EP, 10))
        assert m.on_hint(ID, EP, 11, "attacker")
        period(m, {ID: holder})
        assert m.entries[ID].endpoint == EP_OLD
        holder.announcement = Announcement(ID, EP, 11)
        admitted = m.on_hint(ID, EP, 11, "honest")
        period(m, {ID: holder})
        state = (m.entries[ID].endpoint, m.entries[ID].seq)
        if variant == "revised":
            assert admitted and state == (EP, 11), (variant, state)
        else:
            assert not admitted and state == (EP_OLD, 9), (variant, state)


def test_unchanged_endpoint_update():
    for variant in VARIANTS:
        m = machine(variant)
        m.install(Entry(ID, EP, 10))
        resp = {ID: Responder(Announcement(ID, EP, 11))}
        m.on_hint(ID, EP, 12, "attacker")
        honest = m.on_hint(ID, EP, 11, "honest")
        period(m, resp)
        if variant == "revised":
            assert honest and m.entries[ID].seq == 11
        else:
            assert not honest and m.entries[ID].seq == 10


def test_sustained_attack():
    horizon = 12
    for variant in VARIANTS:
        m = machine(variant, budget=2)
        m.install(Entry(ID, EP_OLD, 10))
        resp = {ID: Responder(Announcement(ID, EP, 11))}
        promoted_at = None
        for t in range(horizon):
            m.on_hint(ID, EP, 100 + t, "attacker")
            m.on_hint(ID, EP, 11, "honest")
            period(m, resp)
            if promoted_at is None and m.entries[ID].seq == 11:
                promoted_at = t
        if variant == "revised":
            assert promoted_at == 0, (variant, promoted_at)
        else:
            assert promoted_at is None, (variant, promoted_at)
            assert m.entries[ID].endpoint == EP_OLD


def test_same_source_exact_duplicate():
    m = machine("revised")
    m.install(Entry(ID, EP_OLD, 10))
    assert m.on_hint(ID, EP, 11, "a")
    assert not m.on_hint(ID, EP, 11, "a")
    assert m.stats.dropped_duplicate == 1
    assert m.on_hint(ID, EP, 11, "b")
    assert m.on_hint(ID, EP, 12, "a")
    assert len(m.cands[ID]) == 3 and m.check_invariant()

    assert not m.on_hint(ID, EP, 13, "a")
    assert m.stats.dropped_quota == 1


def test_cross_source_identical_statements_are_independent():
    m = machine("revised")
    m.install(Entry(ID, EP_OLD, 10))
    resp = {ID: Responder(Announcement(ID, EP, 11))}
    assert m.on_hint(ID, EP, 11, "attacker")
    assert m.on_hint(ID, EP, 11, "honest")
    blocked = {"first": True}

    def exchange(cand):
        if blocked["first"]:
            blocked["first"] = False
            return False
        return m.modelled_exchange(resp, lambda nid, ep: True)(cand)

    m.begin_period()
    m.run_promotions(exchange=exchange)
    assert m.stats.promotions_attempted == 1
    assert m.entries[ID].endpoint == EP_OLD
    assert m.negatively_cached(ID, EP, 11, "attacker")
    assert not m.negatively_cached(ID, EP, 11, "honest")
    assert m._find(ID, EP, 11, "honest") is not None
    m.expire()
    m.begin_period()
    m.run_promotions(exchange=exchange)
    assert m.entries[ID].endpoint == EP and m.entries[ID].seq == 11
    assert m.stats.promotions_attempted == 2
    assert m.check_invariant()


def test_max_sequence_forgery_does_not_block():
    m = machine("revised")
    m.install(Entry(ID, EP_OLD, 10))
    resp = {ID: Responder(Announcement(ID, EP, 11))}
    assert m.on_hint(ID, EP, MAX_SEQ, "attacker")
    assert m.on_hint(ID, EP, 11, "honest")
    period(m, resp)
    assert (m.entries[ID].endpoint, m.entries[ID].seq) == (EP, 11)


def test_state_bounds_with_statement_keys():
    budget, ttl = 3, 5
    m = machine("revised", budget=budget, neg_ttl=ttl)
    m.install(Entry(ID, EP_OLD, 10))
    resp = {ID: Responder(Announcement(ID, EP, 11))}
    for t in range(40):
        for s in range(3):
            for j in range(4):
                m.on_hint(ID, EP, 1000 + 100 * t + 10 * s + j, "atk-%d" % s)
        held = sum(1 for c in m.cands.get(ID, []) if c.source.startswith("atk"))
        assert held <= m.quota_per_source * 3
        period(m, resp)
        assert len(m.neg) <= budget * ttl
    assert m.entries[ID].seq == 10


def test_limit_inside_one_class():
    m = machine("revised")
    m.install(Entry(ID, EP_OLD, 9))
    holder = Responder(Announcement(ID, EP, 10))
    assert m.on_hint(ID, EP, 11, "shared-prefix")
    period(m, {ID: holder})
    holder.announcement = Announcement(ID, EP, 11)
    assert not m.on_hint(ID, EP, 11, "shared-prefix")
    assert m.on_hint(ID, EP, 11, "other-prefix")


def test_concurrent_rounds_match_sequential():
    def run(w):
        m = machine("revised", budget=8)
        resp = {}
        for i in range(12):
            m.install(Entry(i, "old-%d" % i, 1))
            resp[i] = Responder(Announcement(i, "new-%d" % i, 2))
            m.on_hint(i, "new-%d" % i, 2, "honest-%d" % (i % 3))
            m.on_hint(i, "fake-%d" % i, 5, "attacker")
        for _ in range(4):
            m.begin_period()
            m.run_promotions(resp, concurrency=w)
            assert m.spent <= m.budget and m.check_invariant()
            m.expire()
        return {k: (e.endpoint, e.seq) for k, e in m.entries.items()}
    assert run(1) == run(4)


CASES = [
    test_shadow_scenario,
    test_redelivery_after_failure,
    test_pre_poisoning,
    test_unchanged_endpoint_update,
    test_sustained_attack,
    test_same_source_exact_duplicate,
    test_cross_source_identical_statements_are_independent,
    test_max_sequence_forgery_does_not_block,
    test_state_bounds_with_statement_keys,
    test_limit_inside_one_class,
    test_concurrent_rounds_match_sequential,
]


def main():
    for case in CASES:
        case()
        print("  pass  %s" % case.__name__)
    print("%d of %d duplicate-statement checks pass" % (len(CASES), len(CASES)))


if __name__ == "__main__":
    main()
