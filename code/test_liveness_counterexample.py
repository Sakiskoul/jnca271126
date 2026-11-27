import sys

from hermes_state import Announcement, Candidate, Entry, PromotionMachine, Responder

CASES = []


def case(name):
    def wrap(fn):
        CASES.append((name, fn))
        return fn
    return wrap


def machine(**kw):
    opts = dict(budget=16, cand_slots=4, quota_per_source=2, cand_ttl=100,
                global_cands=64, fair_slots=True, evict_on_failure=False)
    opts.update(kw)
    return PromotionMachine(**opts)


def honest_world(m, node_id=7, endpoint="new-honest", seq=2):
    m.install(Entry(node_id=node_id, endpoint="old-honest", seq=1))
    responders = {node_id: Responder(Announcement(node_id, endpoint, seq))}
    return responders


def present(m, node_id, endpoint):
    return m._find(node_id, endpoint) is not None


def run_round(m, responders):
    m.begin_period()
    result = m.run_promotions(responders)
    m.expire()
    return result


@case("an admitted honest candidate survives a four-source flood")
def displacement():
    m = machine()
    responders = honest_world(m)
    admitted = m.on_hint(7, "new-honest", 2, "honest", honest=True)
    for i in range(4):
        m.on_hint(7, "fake-%d" % i, 999, "attacker-%d" % i)
    retained = present(m, 7, "new-honest")
    run_round(m, responders)
    stored = m.entries[7].endpoint
    return (admitted and retained and stored == "new-honest",
            "admitted %s, retained %s, stored %s"
            % (admitted, retained, stored))


@case("an honest candidate arriving after the flood is admitted or refused cleanly")
def after_flood():
    m = machine()
    responders = honest_world(m)
    for i in range(4):
        m.on_hint(7, "fake-%d" % i, 999, "attacker-%d" % i)
    admitted = m.on_hint(7, "new-honest", 2, "honest", honest=True)
    run_round(m, responders)
    stored = m.entries[7].endpoint


    consistent = (not admitted) or stored == "new-honest"
    return consistent, "admitted %s, stored %s" % (admitted, stored)


@case("repeated displacement pressure does not lose an admitted candidate")
def repeated():
    m = machine()
    responders = honest_world(m)
    admitted = m.on_hint(7, "new-honest", 2, "honest", honest=True)
    for wave in range(5):
        for i in range(4):
            m.on_hint(7, "fake-%d-%d" % (wave, i), 999,
                      "attacker-%d" % (wave * 4 + i))
    retained = present(m, 7, "new-honest")
    return admitted and retained, "admitted %s, retained %s" % (admitted,
                                                                retained)


@case("interleaved arrivals keep the admitted candidate")
def interleaved():
    m = machine()
    responders = honest_world(m)
    m.on_hint(7, "fake-a", 999, "attacker-a")
    admitted = m.on_hint(7, "new-honest", 2, "honest", honest=True)
    m.on_hint(7, "fake-b", 999, "attacker-b")
    m.on_hint(7, "fake-c", 999, "attacker-c")
    m.on_hint(7, "fake-d", 999, "attacker-d")
    retained = present(m, 7, "new-honest")
    return admitted and retained, "admitted %s, retained %s" % (admitted,
                                                                retained)


@case("source counts around the slot capacity")
def around_capacity():
    out, ok = [], True
    for sources in (2, 3, 4, 5, 6):
        m = machine()
        honest_world(m)
        admitted = m.on_hint(7, "new-honest", 2, "honest", honest=True)
        for i in range(sources):
            m.on_hint(7, "fake-%d" % i, 999, "attacker-%d" % i)
        retained = present(m, 7, "new-honest")
        ok = ok and admitted and retained
        out.append("%d:%s" % (sources, "kept" if retained else "LOST"))
    return ok, " ".join(out)


@case("different budgets and lifetimes keep the admitted candidate")
def budgets_and_ttls():
    out, ok = [], True
    for budget in (1, 4, 16):
        for ttl in (1, 10, 100):
            m = machine(budget=budget, cand_ttl=ttl)
            honest_world(m)
            admitted = m.on_hint(7, "new-honest", 2, "honest", honest=True)
            for i in range(4):
                m.on_hint(7, "fake-%d" % i, 999, "attacker-%d" % i)
            retained = present(m, 7, "new-honest")
            ok = ok and admitted and retained
            if not retained:
                out.append("budget %d ttl %d LOST" % (budget, ttl))
    return ok, "all kept" if ok else " ".join(out)


@case("the oldest pending candidate is attempted, not merely admitted")
def oldest_is_attempted():
    m = machine()
    responders = honest_world(m)
    m.on_hint(7, "new-honest", 2, "honest", honest=True)
    for i in range(4):
        m.on_hint(7, "fake-%d" % i, 999, "attacker-%d" % i)
    run_round(m, responders)
    reached = m.entries[7].endpoint == "new-honest"
    return reached, "admitted %d, attempted %d, stored %s" % (
        m.stats.admitted, m.stats.promotions_attempted, m.entries[7].endpoint)


@case("a later candidate may be displaced, and the oldest still is not")
def later_may_go():
    m = machine()
    honest_world(m)
    m.on_hint(7, "new-honest", 2, "honest", honest=True)
    for i in range(5):
        m.on_hint(7, "fake-%d" % i, 999, "attacker-%d" % i)
    slots = m.cands.get(7, [])
    oldest_kept = present(m, 7, "new-honest")
    some_displaced = len(slots) < 6
    return oldest_kept and some_displaced, \
        "oldest kept %s, slots now %d of 6 admitted" % (oldest_kept,
                                                        len(slots))


@case("the published rule of the first draft loses the same candidate")
def old_rule_fails():
    def trial(rule):
        m = machine(displace=rule)
        responders = honest_world(m)
        m.on_hint(7, "new-honest", 2, "honest", honest=True)
        for i in range(4):
            m.on_hint(7, "fake-%d" % i, 999, "attacker-%d" % i)
        kept = present(m, 7, "new-honest")
        run_round(m, responders)
        return kept, m.entries[7].endpoint

    old_kept, old_stored = trial("age")
    new_kept, new_stored = trial("recent")
    ok = (not old_kept) and new_kept and new_stored == "new-honest"
    return ok, "age rule kept %s stored %s, recent rule kept %s stored %s" % (
        old_kept, old_stored, new_kept, new_stored)


@case("c=1 is outside the lemma and the guarantee does not hold there")
def single_slot():
    m = machine(cand_slots=1, quota_per_source=1)
    honest_world(m)
    admitted = m.on_hint(7, "new-honest", 2, "honest", honest=True)
    m.on_hint(7, "fake-0", 999, "attacker-0")
    kept = present(m, 7, "new-honest")
    return admitted and not kept, \
        "admitted %s, still present at c=1 %s" % (admitted, kept)


@case("a later honest candidate is displaced, so the liveness guarantee needs retention")
def later_honest_displaced():
    m = machine(quota_per_source=2)
    honest_world(m)
    first = m.on_hint(7, "honest-a", 2, "honest", honest=True)
    second = m.on_hint(7, "honest-b", 3, "honest", honest=True)
    for i in range(4):
        m.on_hint(7, "fake-%d" % i, 999, "attacker-%d" % i)
    kept_first = present(m, 7, "honest-a")
    kept_second = present(m, 7, "honest-b")
    ok = first and second and kept_first and not kept_second
    return ok, "earliest kept %s, later admitted %s then kept %s" % (
        kept_first, second, kept_second)


def main():
    passed = 0
    for name, fn in CASES:
        try:
            ok, detail = fn()
        except Exception as exc:
            ok, detail = False, "raised %s: %s" % (type(exc).__name__, exc)
        passed += bool(ok)
        print("  %-58s %s   %s" % (name, "pass" if ok else "FAIL", detail))
    print("\n%d of %d checks pass" % (passed, len(CASES)))
    return 0 if passed == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
