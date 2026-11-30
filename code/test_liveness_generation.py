import time

from hermes_state import (REVISED, Announcement, BucketTable, Entry,
                          PromotionMachine, Responder)

SELF = 0x5A << 248
ID = (0x3C << 248) | 77
EP_A, EP_B = "10.0.0.1:30303", "10.0.1.1:30303"


def machine(k=4, fail_limit=3):
    t = BucketTable(SELF, k=k, replacements=3, fail_limit=fail_limit,
                    bucket_prefix_limit=None, table_prefix_limit=None)
    return PromotionMachine(budget=16, table=t, **REVISED), t


def same_bucket(table, node_id, count):
    out, x = [], node_id
    while len(out) < count:
        x += 1
        if table.bucket_of(x) == table.bucket_of(node_id):
            out.append(x)
    return out


def test_old_proof_after_newer_version_same_endpoint():
    m, t = machine()
    m.install(Entry(ID, EP_A, 10))
    snap = BucketTable.snapshot(m.entries[ID])
    assert m.install_verified(ID, EP_A, 11) == "updated"
    assert t.on_check(m, ID, Announcement(ID, EP_A, 10), snapshot=snap) == "superseded"
    e = m.entries[ID]
    assert (e.endpoint, e.seq, e.fails) == (EP_A, 11, 0)
    assert m.stats.liveness_failures == 0 and m.stats.checks_superseded == 1

    m2, t2 = machine()
    m2.install(Entry(ID, EP_A, 10))
    m2.install_verified(ID, EP_A, 11)
    assert t2.on_check(m2, ID, Announcement(ID, EP_A, 10),
                       checked_endpoint=EP_A) == "failed"
    assert m2.entries[ID].fails == 1

def test_old_timeout_after_newer_version():
    m, t = machine()
    m.install(Entry(ID, EP_A, 10))
    snap = BucketTable.snapshot(m.entries[ID])
    m.install_verified(ID, EP_A, 11)
    assert t.on_check(m, ID, None, snapshot=snap) == "superseded"
    assert m.entries[ID].fails == 0 and m.stats.liveness_failures == 0

def test_endpoint_change_before_the_result():
    for answer in (None, Announcement(ID, EP_A, 10)):
        m, t = machine()
        m.install(Entry(ID, EP_A, 10))
        snap = BucketTable.snapshot(m.entries[ID])
        m.install_verified(ID, EP_B, 11)
        assert t.on_check(m, ID, answer, snapshot=snap) == "superseded"
        e = m.entries[ID]
        assert (e.endpoint, e.seq, e.fails) == (EP_B, 11, 0)


def test_removal_and_reinsertion_same_statement():
    m, t = machine()
    m.install(Entry(ID, EP_A, 10))
    snap = BucketTable.snapshot(m.entries[ID])
    t.remove(m, ID)
    assert ID not in m.entries
    assert m.install_verified(ID, EP_A, 10) == "inserted"
    assert m.entries[ID].gen != snap.gen
    assert t.on_check(m, ID, None, snapshot=snap) == "superseded"
    assert m.entries[ID].fails == 0


def test_unchanged_silent_entry_is_removed():
    m, t = machine(k=1, fail_limit=3)
    m.install(Entry(ID, EP_A, 10))
    other = same_bucket(t, ID, 1)[0]
    assert m.install_verified(other, EP_B, 1) == "replacement"
    results = []
    for _ in range(3):
        snap = BucketTable.snapshot(m.entries[ID])
        results.append(t.on_check(m, ID, None, snapshot=snap))
    assert results == ["failed", "failed", "evicted"], results
    assert ID not in m.entries
    nxt = m.entries[other]
    assert nxt.fails == 0 and nxt.gen > snap.gen
    assert t.check_bounds(m)


def test_valid_proof_for_current_version():
    m, t = machine()
    m.install(Entry(ID, EP_A, 10))
    for _ in range(2):
        t.on_check(m, ID, None, snapshot=BucketTable.snapshot(m.entries[ID]))
    assert m.entries[ID].fails == 2
    m.clock = 7
    snap = BucketTable.snapshot(m.entries[ID])
    assert t.on_check(m, ID, Announcement(ID, EP_A, 12), snapshot=snap) == "live"
    e = m.entries[ID]
    assert (e.seq, e.fails, e.last_live) == (12, 0, 7)
    assert e.gen != snap.gen


def test_hints_change_no_version():
    m, t = machine()
    m.install(Entry(ID, EP_A, 10))
    snap = BucketTable.snapshot(m.entries[ID])
    stamp = m.entries[ID].last_checked
    for s in range(4):
        m.on_hint(ID, EP_B, 11 + s, "adv-%d" % s)
    e = m.entries[ID]
    assert e.gen == snap.gen and e.last_checked == stamp
    assert t.on_check(m, ID, None, snapshot=snap) == "failed"
    assert m.entries[ID].fails == 1


def test_concurrent_period_same_endpoint():
    m, t = machine()
    m.install(Entry(ID, EP_A, 10))
    resp = {ID: Responder(Announcement(ID, EP_A, 11))}
    m.on_hint(ID, EP_A, 11, "a")
    m.begin_period()

    def check(entry):
        time.sleep(0.05)
        return Announcement(ID, EP_A, entry.seq)

    outcomes = m.run_period(m.modelled_exchange(resp, lambda nid, ep: True),
                            check=check, concurrency=4, maint_budget=1)
    assert outcomes == [(ID, "superseded")], outcomes
    e = m.entries[ID]
    assert (e.endpoint, e.seq, e.fails) == (EP_A, 11, 0)
    assert m.stats.liveness_failures == 0 and m.check_invariant()


CASES = [
    test_old_proof_after_newer_version_same_endpoint,
    test_old_timeout_after_newer_version,
    test_endpoint_change_before_the_result,
    test_removal_and_reinsertion_same_statement,
    test_unchanged_silent_entry_is_removed,
    test_valid_proof_for_current_version,
    test_hints_change_no_version,
    test_concurrent_period_same_endpoint,
]


def main():
    for case in CASES:
        case()
        print("  pass  %s" % case.__name__)
    print("%d of %d liveness-version checks pass" % (len(CASES), len(CASES)))


if __name__ == "__main__":
    main()
