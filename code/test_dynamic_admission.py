import math
import random

from hermes_state import Announcement, Entry, PromotionMachine, Responder


def make(**kwargs):
    options = dict(budget=1, cand_slots=4, quota_per_source=2,
                   global_cands=64, global_per_source=32, cand_ttl=100,
                   reserve_frac=0.0, neg_ttl=3)
    options.update(kwargs)
    return PromotionMachine(**options)


def rejected_identifiers_allocate_nothing():
    m = make(global_cands=1)
    assert m.on_hint(0, "held", 1, "holder")
    for node in range(1, 100001):
        assert not m.on_hint(node, "rejected-%d" % node, 1,
                             "rejected-source-%d" % node)
    assert m.total_cands() == len(m.cands) == len(m.queues) == len(m.active) == 1
    assert m.stats.dropped_global == 100000 and m.check_invariant()


def historical_sources_are_not_retained():
    m = make(neg_ttl=2)
    for i in range(10000):
        m.begin_period()
        assert m.on_hint(i, "ep-%d" % i, 1, "source-%d" % i)
        m.run_promotions(exchange=lambda candidate: False)
        assert m.check_invariant()
        assert not m.cands and not m.queues and not m.active
        assert len(m.neg) <= m.budget * m.neg_ttl


def failed_sequence_does_not_poison_an_honest_endpoint():
    m = make()
    m.install(Entry(7, "old", 1))
    responders = {7: Responder(Announcement(7, "new", 2))}
    assert m.on_hint(7, "new", 999, "attacker")
    m.begin_period()
    m.run_promotions(responders)
    assert m.entries[7].endpoint == "old"
    assert m.negatively_cached(7, "new", 999, "attacker")
    assert (7, "new", 999, "attacker") in m.neg
    assert not m.on_hint(7, "new", 999, "attacker")
    assert m.on_hint(7, "new", 2, "honest")
    m.begin_period()
    m.run_promotions(responders)
    assert m.entries[7].endpoint == "new" and m.entries[7].seq == 2
    assert m.check_invariant()


def pending_sources_cannot_be_overtaken_by_churn():
    m = make()
    assert m.on_hint(7, "honest", 2, "honest")
    assert m.on_hint(8, "attacker-0", 9, "attacker-0")
    seen = []
    for period in range(2):
        m.begin_period()
        m.run_promotions(exchange=lambda candidate: seen.append(candidate.node_id)
                         or False)
        m.on_hint(9 + period, "attacker-%d" % (period + 1), 9,
                  "attacker-%d" % (period + 1))
        assert m.check_invariant()
    assert 7 in seen and seen.index(7) < 2


def fifo_bound_with_mid_period_arrivals():
    checked = 0
    for active_count in (1, 2, 4, 8, 16):
        for ahead in (0, 1, 3):
            for budget in (1, 2, 7):
                m = make(budget=budget, global_cands=128)

                serial = [1000]

                def fill_attackers():
                    for slots in list(m.cands.values()):
                        for item in list(slots):
                            if item.source != "honest":
                                m.remove_candidate(item)
                    for j in range(active_count - 1):
                        serial[0] += 1
                        assert m.on_hint(serial[0], "adv-%d" % serial[0], 9,
                                         "adv-%d" % serial[0])

                fill_attackers()
                for j in range(ahead):
                    assert m.on_hint(j, "ahead-%d" % j, 1, "honest")
                assert m.on_hint(7, "honest-target", 2, "honest")
                visited = []

                def exchange(candidate):
                    visited.append(candidate.node_id)


                    m.remove_candidate(candidate)
                    fill_attackers()
                    assert m.check_invariant()
                    assert m.active_sources() <= active_count
                    return False

                bound = math.ceil((ahead + 1) * active_count / budget)
                for period in range(bound):
                    m.begin_period()
                    m.run_promotions(exchange=exchange)
                    if 7 in visited:
                        break
                assert 7 in visited, (active_count, ahead, budget, visited)
                assert visited.index(7) + 1 <= (ahead + 1) * active_count
                assert [node for node in visited if node < ahead] == list(range(ahead))
                checked += 1
    assert checked == 45


def oldest_survives_all_source_occupancy_patterns():
    import itertools
    for capacity in (2, 3, 4, 5):
        for sources in itertools.product(range(3), repeat=capacity):
            m = make(cand_slots=capacity, quota_per_source=capacity)
            for index, source in enumerate(sources):
                assert m.on_hint(7, "ep-%d" % index, 2, "src-%d" % source)
            assert m.on_hint(7, "new", 3, "new-source")
            assert m._find(7, "ep-0") is not None
            assert m.check_invariant()


def expiry_and_success_remove_all_queue_metadata():
    m = make(cand_ttl=1, budget=1)
    m.install(Entry(7, "incumbent", 1))
    assert m.on_hint(8, "fail", 1, "first")
    assert m.on_hint(7, "expires", 9, "second")
    m.begin_period()
    m.run_promotions(exchange=lambda candidate: False)
    m.expire()
    assert m.entries[7].endpoint == "incumbent"
    assert not m.cands and not m.queues and not m.active
    assert m.check_invariant()

    m = make()
    assert m.on_hint(7, "authorised", 2, "a")
    assert m.on_hint(7, "other", 3, "b")
    m.begin_period()
    m.run_promotions({7: Responder(Announcement(7, "authorised", 2))})
    assert m.entries[7].endpoint == "authorised"
    assert not m.cands and not m.queues and not m.active
    assert m.check_invariant()


def randomized_mutations_keep_exact_bounds():
    for seed in (17, 29, 43, 101, 997):
        rng = random.Random(seed)
        m = make(budget=3, global_cands=16, global_per_source=5,
                 cand_slots=3, cand_ttl=4, neg_ttl=3)
        for period in range(100):
            m.begin_period()
            for index in range(rng.randrange(5, 30)):
                m.on_hint(rng.randrange(10), "ep-%d-%d" % (period, index),
                          2 + period, "src-%d" % rng.randrange(20))
                assert m.check_invariant()
                assert m.total_cands() <= m.global_cands
                assert len(m.cands) <= m.total_cands()
                assert len(m.queues) == len(m.active) <= m.total_cands()
            m.run_promotions(exchange=lambda candidate: rng.random() < 0.1)
            m.expire()
            assert m.check_invariant()
            assert len(m.neg) <= m.budget * m.neg_ttl
            assert m.spent <= m.budget


def main():
    tests = [rejected_identifiers_allocate_nothing,
             historical_sources_are_not_retained,
             failed_sequence_does_not_poison_an_honest_endpoint,
             pending_sources_cannot_be_overtaken_by_churn,
             fifo_bound_with_mid_period_arrivals,
             oldest_survives_all_source_occupancy_patterns,
             expiry_and_success_remove_all_queue_metadata,
             randomized_mutations_keep_exact_bounds]
    for test in tests:
        test()
        print("PASS", test.__name__)
    print("%d dynamic-admission regression groups passed" % len(tests))


if __name__ == "__main__":
    main()
