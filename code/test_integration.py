import asyncio
import sys
import threading

import enr
import hermes_net as net
from hermes_session import Responder, commitment
from hermes_state import Entry, MAX_SEQ, PromotionMachine

CASES = []
LOOPBACK = "127.0.0.1"


def case(name):
    def wrap(fn):
        CASES.append((name, fn))
        return fn
    return wrap


class Loop:
    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def call(self, coro, timeout=10.0):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    def close(self):
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=5.0)


def encode_record(algorithm, signer, pk, endpoint, seq, node_id=None):
    ip, _, port = endpoint.rpartition(":")
    ident = enr.HermesIdentity(algorithm, signer=signer, pk=pk)
    record = ident.build(ip=ip, udp=int(port), tcp=int(port), seq=seq)
    if node_id is not None:
        record.pairs[b"nid"] = node_id
    return record.encode()


class Peer:
    def __init__(self, loop, algorithm="ML-DSA-44"):
        self.loop = loop
        self.algorithm = algorithm
        self.responder = Responder(algorithm, endpoint="", seq=1)
        self.servers = []
        self.listen()

    @property
    def node_id(self):
        return commitment(self.algorithm, self.responder.pk)

    @property
    def key(self):
        return int.from_bytes(self.node_id, "big")

    def listen(self):
        server, port, _ = self.loop.call(
            net.run_responder_folded(self.responder, host=LOOPBACK))
        self.servers.append(server)
        self.responder.endpoint = "%s:%d" % (LOOPBACK, port)
        return self.responder.endpoint

    def rehome(self):
        self.listen()
        self.responder.seq += 1

    def publish(self, endpoint=None, seq=None, node_id=None):
        return encode_record(
            self.algorithm, self.responder._signer, self.responder.pk,
            endpoint if endpoint is not None else self.responder.endpoint,
            seq if seq is not None else self.responder.seq, node_id)

    def close(self, loop):
        async def shut():
            for server in self.servers:
                server.close()
            for server in self.servers:
                await server.wait_closed()
        loop.call(shut())


def forged(victim, endpoint, seq):
    other = enr.HermesIdentity("ML-DSA-44")
    return encode_record("ML-DSA-44", other.signer, other.pk, endpoint, seq,
                         node_id=victim.node_id)


class World:
    def __init__(self, loop, peers=3, budget=8, **kw):
        opts = dict(budget=budget, cand_slots=4, quota_per_source=2,
                    cand_ttl=100, global_cands=64, fair_slots=True,
                    evict_on_failure=False)
        opts.update(kw)
        self.loop = loop
        self.machine = PromotionMachine(**opts)
        self.peers = [Peer(loop) for _ in range(peers)]
        for p in self.peers:
            self.machine.install(Entry(p.key, p.responder.endpoint, 1))
        self.delivered = []
    def deliver(self, blob, source, honest=False):
        node_id, endpoint, seq = enr.HermesIdentity.parse_hint(
            enr.Record.decode(blob))
        key = int.from_bytes(node_id, "big")
        self.delivered.append((key, endpoint, seq))
        return self.machine.on_hint(key, endpoint, seq, source, honest=honest)

    def exchange(self, cand) -> bool:
        host, _, port = cand.endpoint.rpartition(":")
        try:
            ok, _, _ = self.loop.call(
                net.promote_folded(b"\x02" * 32, cand.node_id.to_bytes(32,
                                                                       "big"),
                                   cand.endpoint, cand.seq, host, int(port),
                                   timeout=3.0))
        except Exception:
            return False
        return bool(ok)

    def period(self):
        self.machine.begin_period()
        before = self.machine.stats.promotions_succeeded
        self.machine.run_promotions(exchange=self.exchange)
        self.machine.expire()
        return self.machine.stats.promotions_succeeded - before

    def hops(self, target=0, alpha=3):
        return self.machine.select_contacts(target, alpha)

    def close(self):
        for p in self.peers:
            p.close(self.loop)


def with_world(fn, **kw):
    loop = Loop()
    w = None
    try:
        w = World(loop, **kw)
        return fn(w)
    finally:
        if w is not None:
            w.close()
        loop.close()


@case("a real rehome travels as a serialized record and becomes a next hop")
def endpoint_change():
    def body(w):
        peer = w.peers[1]
        before = w.machine.entries[peer.key].endpoint
        peer.rehome()
        blob = peer.publish()
        admitted = w.deliver(blob, "honest", honest=True)
        decoded = w.delivered[-1]
        tuple_ok = decoded == (peer.key, peer.responder.endpoint,
                               peer.responder.seq)
        promoted = w.period()
        after = w.machine.entries[peer.key]
        hops = dict(w.hops(target=peer.key))
        ok = (admitted and tuple_ok and promoted == 1
              and (after.endpoint, after.seq) == decoded[1:]
              and before != after.endpoint
              and hops.get(peer.key) == after.endpoint)
        return ok, ("decoded tuple is the announcement %s, table now at the "
                    "decoded endpoint and sequence %s"
                    % (tuple_ok, (after.endpoint, after.seq) == decoded[1:]))
    return with_world(body)


@case("mutating only the serialized endpoint changes what is dialled")
def mutated_endpoint():
    def body(w):
        peer = w.peers[1]
        before = w.machine.entries[peer.key].endpoint
        peer.rehome()
        wrong = w.peers[2].responder.endpoint
        w.deliver(peer.publish(endpoint=wrong), "honest", honest=True)
        cand_ep = w.delivered[-1][1]
        promoted = w.period()
        after = w.machine.entries[peer.key].endpoint
        ok = (cand_ep == wrong and promoted == 0 and after == before
              and w.machine.stats.promotions_attempted >= 1)
        return ok, ("candidate carries the mutated endpoint %s, promoted %d, "
                    "incumbent kept %s" % (cand_ep == wrong, promoted,
                                           after == before))
    return with_world(body)


@case("mutating only the serialized sequence number is not ignored")
def mutated_sequence():
    def body(w):
        peer = w.peers[1]
        peer.rehome()
        higher = peer.responder.seq + 5
        admitted_hi = w.deliver(peer.publish(seq=higher), "honest",
                                honest=True)
        seq_seen = w.delivered[-1][2]
        promoted_hi = w.period()
        stale = w.deliver(peer.publish(seq=1), "honest", honest=True)
        ok = (admitted_hi and seq_seen == higher and promoted_hi == 0
              and not stale and w.machine.entries[peer.key].seq == 1)
        return ok, ("unannounced sequence admitted and refused at the "
                    "responder %s, stale sequence refused at admission %s"
                    % (admitted_hi and promoted_hi == 0, not stale))
    return with_world(body)


@case("a record naming another identity at this endpoint is refused")
def mismatched_identity():
    def body(w):
        a, b = w.peers[1], w.peers[2]
        before = w.machine.entries[b.key].endpoint
        blob = a.publish(node_id=b.node_id, seq=5)
        admitted = w.deliver(blob, "attacker-0")
        promoted = w.period()
        after = w.machine.entries[b.key].endpoint
        return admitted and promoted == 0 and after == before, \
            "admitted %s, promoted %d, other identity untouched %s" % (
                admitted, promoted, after == before)
    return with_world(body)


@case("a forged record for a live identity is refused and the incumbent kept")
def invalid_hint():
    def body(w):
        victim = w.peers[1]
        before = w.machine.entries[victim.key].endpoint
        admitted = w.deliver(forged(victim, w.peers[2].responder.endpoint, 99),
                             "attacker-0")
        promoted = w.period()
        after = w.machine.entries[victim.key].endpoint
        ok = (admitted and promoted == 0 and after == before
              and w.machine.stats.entries_evicted_without_auth == 0)
        return ok, "promoted %d, incumbent kept %s" % (promoted,
                                                       after == before)
    return with_world(body)


@case("a record naming a dead endpoint leaves the incumbent in place")
def dead_endpoint():
    def body(w):
        peer = w.peers[1]
        before = w.machine.entries[peer.key].endpoint
        dead = "%s:1" % LOOPBACK
        w.deliver(forged(peer, dead, 50), "attacker-1")
        promoted = w.period()
        after = w.machine.entries[peer.key].endpoint
        cached = w.machine.negatively_cached(peer.key, dead, 50, "attacker-1")
        return promoted == 0 and after == before and cached, \
            "promoted %d, incumbent kept %s, negatively cached %s" % (
                promoted, after == before, cached)
    return with_world(body)


@case("a pending candidate is never returned as a next hop")
def contact_rule():
    def body(w):
        peer = w.peers[1]
        peer.rehome()
        w.deliver(peer.publish(), "honest", honest=True)
        endpoint = w.delivered[-1][1]
        leaked = endpoint in [ep for _, ep in w.hops(target=peer.key)]
        w.period()
        after = endpoint in [ep for _, ep in w.hops(target=peer.key)]
        return (not leaked) and after, \
            "offered as a hop while pending %s, after promotion %s" % (
                leaked, after)
    return with_world(body)

@case("a forged sequence cannot negatively cache an authorised endpoint update")
def negative_cache_statement_scope():
    def body(w):
        peer = w.peers[1]
        old_endpoint = w.machine.entries[peer.key].endpoint
        peer.rehome()
        real_endpoint = peer.responder.endpoint
        assert real_endpoint != old_endpoint
        bad_seq = 999
        offered_forgery = w.deliver(forged(peer, real_endpoint, bad_seq),
                                    "attacker")
        failed = w.period() == 0
        retained = w.machine.entries[peer.key].endpoint == old_endpoint
        cached_statement = w.machine.negatively_cached(peer.key, real_endpoint,
                                                       bad_seq, "attacker")
        admitted_real = w.deliver(peer.publish(), "honest", honest=True)
        promoted_real = w.period() == 1
        installed_real = (w.machine.entries[peer.key].endpoint == real_endpoint
                          and w.machine.entries[peer.key].seq == peer.responder.seq)
        ok = (offered_forgery and failed and retained and cached_statement
              and admitted_real and promoted_real and installed_real)
        return ok, "forged statement refused %s, real statement admitted %s, promoted %s" % (
            failed and cached_statement, admitted_real, installed_real)
    return with_world(body)


@case("an honest serialized update survives a flood of forged records")
def retention_under_flood():
    def body(w):
        peer = w.peers[1]
        peer.rehome()
        admitted = w.deliver(peer.publish(), "honest", honest=True)
        endpoint = w.delivered[-1][1]
        for i in range(6):
            w.deliver(forged(peer, "%s:%d" % (LOOPBACK, 2000 + i), 900 + i),
                      "attacker-%d" % i)
        retained = w.machine._find(peer.key, endpoint) is not None
        w.period()
        moved = w.machine.entries[peer.key].endpoint == endpoint
        return admitted and retained and moved, \
            "retained under 6 sources %s, table at the new endpoint %s" % (
                retained, moved)
    return with_world(body, budget=16)


@case("several identities and endpoints move in one period")
def multi_identity():
    def body(w):
        for peer in w.peers:
            peer.rehome()
            w.deliver(peer.publish(), "src-%d" % (peer.key % 97), honest=True)
        wanted = {k: ep for k, ep, _ in w.delivered}
        promoted = w.period()
        ok = (promoted == len(w.peers)
              and all(w.machine.entries[k].endpoint == ep
                      for k, ep in wanted.items()))
        return ok, "%d identities, %d promoted from decoded records" % (
            len(w.peers), promoted)
    return with_world(body, budget=16)


@case("an exhausted sequence number blocks a serialized recovery")
def max_sequence():
    def body(w):
        peer = w.peers[1]
        w.machine.entries[peer.key] = Entry(peer.key, "%s:9" % LOOPBACK,
                                            MAX_SEQ)
        peer.rehome()
        admitted = w.deliver(peer.publish(seq=MAX_SEQ), "honest", honest=True)
        promoted = w.period()
        stuck = w.machine.entries[peer.key].endpoint == "%s:9" % LOOPBACK
        return (not admitted) and stuck and promoted == 0, \
            "admitted %s, still at the adversarial endpoint %s" % (admitted,
                                                                   stuck)
    return with_world(body)


@case("a cold table is populated from serialized records alone")
def cold_start():
    def body(w):
        w.machine.entries.clear()
        for peer in w.peers:
            w.deliver(peer.publish(), "seed", honest=True)
        promoted = w.period()
        hops = dict(w.hops(target=0, alpha=3))
        ok = promoted == len(w.peers) and len(hops) == len(w.peers)
        return ok, "cold table, %d records, %d promoted, %d next hops" % (
            len(w.peers), promoted, len(hops))
    return with_world(body, budget=16)


@case("expiry boundary: before, at and after the candidate lifetime")
def ttl_boundary():
    def body(w):
        peer = w.peers[1]
        results = []
        for skip in (0, 1, 2):
            peer.rehome()
            w.deliver(peer.publish(), "honest", honest=True)
            for _ in range(skip):
                w.machine.begin_period()
                w.machine.expire()
            results.append((skip, w.period()))
        ok = [p for _, p in results] == [1, 1, 0]
        return ok, "idle periods before the attempt -> promoted: " + ", ".join(
            "%d->%d" % r for r in results)
    return with_world(body, cand_ttl=2, budget=16)


@case("same endpoint, larger forged sequence first: the honest update is kept")
def same_endpoint_sequence_shadowing():
    def body(w):
        peer = w.peers[1]
        peer.rehome()
        real = peer.responder.endpoint
        first = w.deliver(forged(peer, real, peer.responder.seq + 1), "attacker")
        honest = w.deliver(peer.publish(), "honest", honest=True)
        w.period()
        e = w.machine.entries[peer.key]
        return first, honest, (e.endpoint, e.seq) == (real, peer.responder.seq)
    revised = with_world(body)
    endpoint_only = with_world(body, dup_rule="endpoint", neg_scope="statement")
    ok = revised == (True, True, True) and endpoint_only == (True, False, False)
    return ok, "revised (forged, honest, installed) %s, endpoint-only %s" % (
        revised, endpoint_only)


@case("a pre-poisoned next sequence at an unchanged endpoint is still installed")
def pre_poisoned_sequence():
    def body(w):
        peer = w.peers[1]
        ep, s = peer.responder.endpoint, peer.responder.seq
        w.deliver(forged(peer, ep, s + 1), "attacker")
        w.period()
        peer.responder.seq += 1
        admitted = w.deliver(peer.publish(), "honest", honest=True)
        w.period()
        return admitted, w.machine.entries[peer.key].seq == s + 1
    revised = with_world(body)
    endpoint_only = with_world(body, dup_rule="endpoint", neg_scope="statement")
    ok = revised == (True, True) and endpoint_only == (False, False)
    return ok, "revised (admitted, installed) %s, endpoint-only %s" % (
        revised, endpoint_only)


def main():
    passed = 0
    for name, fn in CASES:
        try:
            ok, detail = fn()
        except Exception as exc:
            ok, detail = False, "raised %s: %s" % (type(exc).__name__, exc)
        passed += bool(ok)
        print("  %-68s %s   %s" % (name, "pass" if ok else "FAIL", detail))
    print("\n%d of %d integration checks pass" % (passed, len(CASES)))
    return 0 if passed == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
