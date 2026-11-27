import random
import sys

from hermes_state import Announcement, Entry, PromotionMachine, Responder


def main():
    rng = random.Random(20260729)
    m = PromotionMachine(budget=4, cand_slots=3, quota_per_source=2,
                         global_cands=32, global_per_source=8, cand_ttl=3,
                         reserve_frac=0.25, schedule="source-rr", rng=rng)
    for i in range(8):
        m.install(Entry(i, "ep-%d" % i, 1))
    responders = {3: Responder(Announcement(3, "new-ep-3", 500))}
    checks = 0

    for period in range(12):
        m.begin_period()
        assert m.check_invariant(), "broken after begin_period"
        checks += 1


        for s in range(4):
            for j in range(3):
                m.on_hint(rng.randrange(8), "cand-%d-%d-%d" % (period, s, j),
                          seq=1000 + period, source="src-%d" % s)
        assert m.check_invariant(), "broken after admission and displacement"
        checks += 1


        m.on_hint(3, "new-ep-3", seq=500, source="honest")
        assert m.check_invariant(), "broken after honest admission"
        checks += 1


        m.run_promotions(responders)
        assert m.check_invariant(), "broken after run_promotions"
        checks += 1

        m.expire()
        assert m.check_invariant(), "broken after expire"
        checks += 1

    entry = m.entries.get(3)
    promoted = entry is not None and entry.endpoint == "new-ep-3"
    print("invariant held at %d checkpoints" % checks)
    print("honest candidate promoted:", promoted)
    print("stats:", m.stats)
    if not promoted:
        print("FAIL: the authorised announcement was never promoted")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
