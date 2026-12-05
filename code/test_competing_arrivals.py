from hermes_state import (REVISED, SHARED_SLOTS, Announcement, Entry,
                          PromotionMachine, Responder)

ID, OLD, NEW = 0, "stored", "honest-new"


def run(cfg, classes, periods=20, fresh=False):
    m = PromotionMachine(budget=16, **cfg)
    m.install(Entry(ID, OLD, 1))
    resp = {ID: Responder(Announcement(ID, NEW, 100))}
    for t in range(periods):
        m.begin_period()
        tag = ("%d-" % t) if fresh else ""
        for s in range(min(3, classes)):
            m.on_hint(ID, "b-%d-%d" % (t, s), 200 + t, "adv-%s%d" % (tag, s))
        m.on_hint(ID, NEW, 100, "honest")
        for s in range(min(3, classes), classes):
            m.on_hint(ID, "a-%d-%d" % (t, s), 200 + t, "adv-%s%d" % (tag, s))
        m.run_promotions(resp)
        m.expire()
        assert m.check_invariant()
        if m.entries[ID].endpoint == NEW:
            return t + 1
    return None


def test_shared_slots_lose_the_honest_update():
    for classes in (4, 16):
        for fresh in (False, True):
            assert run(SHARED_SLOTS, classes, fresh=fresh) is None


def test_revised_promotes_in_the_first_period():
    for classes in (1, 4, 16, 64):
        for fresh in (False, True):
            assert run(REVISED, classes, fresh=fresh) == 1


def test_revised_bounds_per_class_state():
    m = PromotionMachine(budget=0, **REVISED)
    m.install(Entry(ID, OLD, 1))
    for j in range(50):
        m.on_hint(ID, "x-%d" % j, 200 + j, "one-class")
    assert len(m.cands[ID]) == REVISED["quota_per_source"]
    assert m.check_invariant()


CASES = [test_shared_slots_lose_the_honest_update,
         test_revised_promotes_in_the_first_period,
         test_revised_bounds_per_class_state]


def main():
    for case in CASES:
        case()
        print("  pass  %s" % case.__name__)
    print("%d of %d competing-arrival checks pass" % (len(CASES), len(CASES)))


if __name__ == "__main__":
    main()
