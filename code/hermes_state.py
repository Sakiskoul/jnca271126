import random
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable, Deque, Dict, List, Optional, Tuple

MAX_SEQ = 2 ** 64 - 1

DUP_RULES = ("source-statement", "endpoint")
NEG_SCOPES = ("source-statement", "statement", "pair")
TABLE_POLICIES = ("revalidate", "naive-lru")
CHECK_POLICIES = ("reserved-sweep", "pending-first")
CLEAR_RULES = ("stale", "all")


@dataclass
class Entry:
    node_id: int
    endpoint: str
    seq: int
    last_live: int = 0
    fails: int = 0
    last_checked: int = 0
    gen: int = 0


@dataclass(frozen=True)
class Announcement:
    node_id: int
    endpoint: str
    seq: int
    alg: str = "ML-DSA-44"


@dataclass
class Candidate:
    node_id: int
    endpoint: str
    seq: int
    source: str
    t_arr: int


    t_seq: int = 0


    attempted: bool = False

    def statement(self) -> Tuple[int, str, int]:
        return (self.node_id, self.endpoint, self.seq)

    def qkey(self) -> Tuple[int, str, int]:
        return (self.node_id, self.endpoint, self.seq)


@dataclass
class Stats:
    admitted: int = 0
    dropped_stale: int = 0
    dropped_duplicate: int = 0
    dropped_negative: int = 0
    dropped_quota: int = 0
    dropped_global: int = 0
    dropped_budget: int = 0
    expired: int = 0
    promotions_attempted: int = 0
    promotions_succeeded: int = 0
    entries_evicted_without_auth: int = 0
    responder_refusals: int = 0

    table_inserted: int = 0
    table_updated: int = 0
    table_replacement: int = 0
    table_refused_prefix: int = 0
    table_lru_evicted: int = 0
    liveness_checks: int = 0
    liveness_failures: int = 0
    evicted_after_liveness: int = 0
    replacements_installed: int = 0

    table_stale: int = 0
    checks_superseded: int = 0
    checks_pending: int = 0
    checks_sweep: int = 0
    rounds: int = 0
    max_rounds_in_period: int = 0


class Responder:
    def __init__(self, announcement: Announcement, channel_bound: bool = True):
        self.announcement = announcement
        self.alg = announcement.alg
        self.channel_bound = channel_bound

    def authorise_and_prove(self, cand: Candidate, channel_ok: bool,
                            requested_alg: Optional[str] = None):
        a = self.announcement
        if (cand.node_id, cand.endpoint, cand.seq) != \
                (a.node_id, a.endpoint, a.seq):
            return None
        if requested_alg is not None and requested_alg != self.alg:
            return None
        if self.channel_bound and not channel_ok:
            return None
        return (self.alg, "pk:%d" % a.node_id, "sig:%d" % a.seq)

    def prove_liveness(self, node_id: int, endpoint: str, channel_ok: bool):
        a = self.announcement
        if node_id != a.node_id or endpoint != a.endpoint:
            return None
        if self.channel_bound and not channel_ok:
            return None
        return (self.alg, "pk:%d" % a.node_id, "live:%d" % a.seq, a)


def log_distance(a: int, b: int) -> int:
    return (a ^ b).bit_length()

class BucketTable:
    def __init__(self, self_id: int, k: int = 16, id_bits: int = 256,
                 n_buckets: int = 17, replacements: int = 10,
                 fail_limit: int = 3, bucket_prefix_limit: Optional[int] = 2,
                 table_prefix_limit: Optional[int] = 10,
                 prefix_of: Optional[Callable[[str], str]] = None,
                 policy: str = "revalidate",
                 check_policy: str = "reserved-sweep"):
        if policy not in TABLE_POLICIES:
            raise ValueError("unknown table policy %r" % policy)
        if check_policy not in CHECK_POLICIES:
            raise ValueError("unknown check policy %r" % check_policy)
        self.check_policy = check_policy


        self.stamp = 0

        self.generation = 0
        self.self_id = self_id
        self.k = k
        self.id_bits = id_bits
        self.n_buckets = n_buckets
        self.min_distance = id_bits - n_buckets
        self.replacements_cap = replacements
        self.fail_limit = fail_limit
        self.bucket_prefix_limit = bucket_prefix_limit
        self.table_prefix_limit = table_prefix_limit
        self.prefix_of = prefix_of or (lambda endpoint: endpoint)
        self.policy = policy

        self.members: Dict[int, List[int]] = {}

        self.repl: Dict[int, List[Entry]] = {}

        self.pending: Deque[int] = deque()
        self.check_cursor = 0


    def bucket_of(self, node_id: int) -> int:
        d = log_distance(self.self_id, node_id)
        if d <= self.min_distance:
            return 0
        return d - self.min_distance - 1

    def size(self) -> int:
        return sum(len(v) for v in self.members.values())

    def _prefix_counts(self, entries: Dict[int, Entry], bucket: Optional[int]):
        ids = (self.members.get(bucket, []) if bucket is not None
               else [i for v in self.members.values() for i in v])
        counts: Dict[str, int] = {}
        for node_id in ids:
            p = self.prefix_of(entries[node_id].endpoint)
            counts[p] = counts.get(p, 0) + 1
        return counts

    def _prefix_ok(self, entries, bucket: int, endpoint: str,
                   ignore: Optional[int] = None) -> bool:
        p = self.prefix_of(endpoint)
        if self.bucket_prefix_limit is not None:
            in_bucket = sum(1 for i in self.members.get(bucket, [])
                            if i != ignore
                            and self.prefix_of(entries[i].endpoint) == p)
            if in_bucket >= self.bucket_prefix_limit:
                return False
        if self.table_prefix_limit is not None:
            in_table = sum(1 for v in self.members.values() for i in v
                           if i != ignore
                           and self.prefix_of(entries[i].endpoint) == p)
            if in_table >= self.table_prefix_limit:
                return False
        return True

    def _stamp(self) -> int:
        self.stamp += 1
        return self.stamp

    def _next_gen(self) -> int:
        self.generation += 1
        return self.generation

    @staticmethod
    def snapshot(entry: Entry) -> Entry:
        return Entry(entry.node_id, entry.endpoint, entry.seq, gen=entry.gen)

    def install(self, machine: "PromotionMachine", entry: Entry) -> str:
        entries = machine.entries
        b = self.bucket_of(entry.node_id)
        current = entries.get(entry.node_id)


        held = current if current is not None else self.waiting(entry.node_id)
        if machine.fresh_install and held is not None and held.seq >= entry.seq:
            machine.stats.table_stale += 1
            return "stale"
        if current is not None:
            if (self.prefix_of(entry.endpoint) != self.prefix_of(current.endpoint)
                    and not self._prefix_ok(entries, b, entry.endpoint,
                                            ignore=entry.node_id)):
                machine.stats.table_refused_prefix += 1
                return "refused-prefix"
            current.endpoint, current.seq = entry.endpoint, entry.seq
            current.last_live, current.fails = machine.clock, 0
            current.last_checked = self._stamp()
            current.gen = self._next_gen()
            self._touch(b, entry.node_id)
            machine.stats.table_updated += 1
            return "updated"
        members = self.members.setdefault(b, [])
        if not self._prefix_ok(entries, b, entry.endpoint):
            machine.stats.table_refused_prefix += 1
            if not members:
                self.members.pop(b, None)
            return "refused-prefix"
        if len(members) < self.k:
            entry.last_live, entry.fails = machine.clock, 0
            entry.last_checked = self._stamp()
            entry.gen = self._next_gen()
            entries[entry.node_id] = entry
            members.append(entry.node_id)
            self._drop_waiting(b, entry.node_id)
            machine.stats.table_inserted += 1
            return "inserted"
        if self.policy == "naive-lru":
            victim = members.pop(0)
            del entries[victim]
            machine.stats.table_lru_evicted += 1
            entry.last_live, entry.fails = machine.clock, 0
            entry.last_checked = self._stamp()
            entry.gen = self._next_gen()
            entries[entry.node_id] = entry
            members.append(entry.node_id)
            self._drop_waiting(b, entry.node_id)
            machine.stats.table_inserted += 1
            return "inserted-evicting"
        self._add_replacement(b, entry)
        if b not in self.pending:
            self.pending.append(b)
        machine.stats.table_replacement += 1
        return "replacement"

    def _touch(self, b: int, node_id: int):
        members = self.members.get(b, [])
        if node_id in members:
            members.remove(node_id)
            members.append(node_id)

    def _add_replacement(self, b: int, entry: Entry):
        lst = [e for e in self.repl.get(b, []) if e.node_id != entry.node_id]
        lst.append(entry)
        if len(lst) > self.replacements_cap:
            lst = lst[-self.replacements_cap:]
        self.repl[b] = lst

    def _drop_waiting(self, b: int, node_id: int):
        lst = self.repl.get(b)
        if lst:
            rest = [e for e in lst if e.node_id != node_id]
            if rest:
                self.repl[b] = rest
            else:
                self.repl.pop(b, None)
    def waiting(self, node_id: int) -> Optional[Entry]:
        for e in self.repl.get(self.bucket_of(node_id), []):
            if e.node_id == node_id:
                return e
        return None

    def seed(self, machine: "PromotionMachine", entry: Entry) -> str:
        return self.install(machine, entry)

    def remove(self, machine: "PromotionMachine", node_id: int):
        b = self.bucket_of(node_id)
        members = self.members.get(b, [])
        if node_id in members:
            members.remove(node_id)
        if not members:
            self.members.pop(b, None)
        machine.entries.pop(node_id, None)

    @staticmethod
    def sweep_share(budget: int) -> int:
        return max(1, budget // 2) if budget > 0 else 0

    def next_checks(self, machine: "PromotionMachine", budget: int) -> List[int]:
        chosen: List[int] = []
        if self.check_policy == "pending-first":
            while self.pending and len(chosen) < budget:
                b = self.pending.popleft()
                members = self.members.get(b, [])
                if members and b in self.repl and self.repl[b]:
                    node_id = members[0]
                    if node_id not in chosen:
                        chosen.append(node_id)
                        machine.stats.checks_pending += 1
            everyone = sorted((machine.entries[i].last_live, i)
                              for v in self.members.values() for i in v)
            for _, node_id in everyone:
                if len(chosen) >= budget:
                    break
                if node_id not in chosen:
                    chosen.append(node_id)
                    machine.stats.checks_sweep += 1
            return chosen
        pending_cap = budget - self.sweep_share(budget)


        while self.pending and len(chosen) < pending_cap:
            b = self.pending.popleft()
            members = self.members.get(b, [])
            if members and b in self.repl and self.repl[b]:
                node_id = members[0]
                if node_id not in chosen:
                    chosen.append(node_id)
                    machine.stats.checks_pending += 1
        order = sorted((machine.entries[i].last_checked, i)
                       for v in self.members.values() for i in v)
        for _, node_id in order:
            if len(chosen) >= budget:
                break
            if node_id not in chosen:
                chosen.append(node_id)
                machine.stats.checks_sweep += 1
        return chosen

    def on_check(self, machine: "PromotionMachine", node_id: int, answer,
                 checked_endpoint: Optional[str] = None,
                 snapshot: Optional[Entry] = None):
        entry = machine.entries.get(node_id)
        if entry is None:
            return "absent"
        if snapshot is not None:
            if entry.gen != snapshot.gen:
                machine.stats.checks_superseded += 1
                return "superseded"
            expect_ep, expect_seq = snapshot.endpoint, snapshot.seq
        elif checked_endpoint is not None and entry.endpoint != checked_endpoint:
            machine.stats.checks_superseded += 1
            return "superseded"
        else:
            expect_ep, expect_seq = entry.endpoint, entry.seq
        b = self.bucket_of(node_id)
        machine.stats.liveness_checks += 1
        entry.last_checked = self._stamp()
        announced = None
        if isinstance(answer, Announcement):
            announced = answer
        elif answer is not None:
            alg, pk, _sig, announced = answer
            if not PromotionMachine._commits(node_id, (alg, pk, None)):
                announced = None
        if announced is not None and (announced.node_id != node_id
                                      or announced.endpoint != expect_ep
                                      or announced.seq < expect_seq):
            announced = None
        answer = announced

        entry.gen = self._next_gen()
        if answer is not None:
            entry.seq = max(entry.seq, announced.seq)
            entry.last_live, entry.fails = machine.clock, 0

            self._touch(b, node_id)
            return "live"
        machine.stats.liveness_failures += 1
        entry.fails += 1
        if entry.fails < self.fail_limit:
            if b in self.repl and self.repl[b] and b not in self.pending:
                self.pending.append(b)
            return "failed"
        self.remove(machine, node_id)
        machine.stats.evicted_after_liveness += 1
        waiting = self.repl.get(b, [])
        while waiting:
            nxt = waiting.pop()
            if nxt.node_id in machine.entries:
                continue
            if not self._prefix_ok(machine.entries, b, nxt.endpoint):
                continue
            nxt.last_live, nxt.fails = machine.clock, 0
            nxt.last_checked = self._stamp()
            nxt.gen = self._next_gen()
            machine.entries[nxt.node_id] = nxt
            self.members.setdefault(b, []).append(nxt.node_id)
            machine.stats.replacements_installed += 1
            break
        if not waiting:
            self.repl.pop(b, None)
        return "evicted"

    def check_bounds(self, machine: "PromotionMachine") -> bool:
        ids = [i for v in self.members.values() for i in v]
        if len(ids) != len(set(ids)) or set(ids) != set(machine.entries):
            return False
        for b, members in self.members.items():
            if len(members) > self.k:
                return False
            if any(self.bucket_of(i) != b for i in members):
                return False
            if self.bucket_prefix_limit is not None:
                counts = self._prefix_counts(machine.entries, b)
                if counts and max(counts.values()) > self.bucket_prefix_limit:
                    return False
        if self.table_prefix_limit is not None:
            counts = self._prefix_counts(machine.entries, None)
            if counts and max(counts.values()) > self.table_prefix_limit:
                return False

        if any(e.node_id in machine.entries
               for v in self.repl.values() for e in v):
            return False
        return all(len(v) <= self.replacements_cap for v in self.repl.values())


REVISED = dict(cand_slots=None, quota_per_source=2, global_cands=256,
               global_per_source=32, reserve_frac=0.25, reserve_low_water=2,
               cand_ttl=8, neg_ttl=20, schedule="source-rr",
               dup_rule="source-statement", neg_scope="source-statement",
               fresh_install=True, clear_rule="stale", stmt_once=True)


SHARED_SLOTS = dict(REVISED, cand_slots=4, displace="recent",
                    dup_rule="endpoint", neg_scope="statement",
                    fresh_install=False, clear_rule="all", stmt_once=False)

class PromotionMachine:
    def __init__(self, budget: int, cand_slots: Optional[int] = None,
                 quota_per_source: int = 2, neg_ttl: int = 20,
                 evict_on_failure: bool = False, fair_slots: bool = True,
                 displace: str = "recent",
                 schedule: str = "source-rr", global_cands: int = 256,
                 global_per_source: int = 32, cand_ttl: int = 8,
                 reserve_frac: float = 0.25, reserve_low_water: int = 2,
                 rng=None, dup_rule: str = "source-statement",
                 neg_scope: str = "source-statement",
                 table: Optional[BucketTable] = None,
                 fresh_install: bool = False, clear_rule: str = "all",
                 stmt_once: bool = False):
        if dup_rule not in DUP_RULES:
            raise ValueError("unknown duplicate rule %r" % dup_rule)
        if neg_scope not in NEG_SCOPES:
            raise ValueError("unknown negative-cache scope %r" % neg_scope)
        if clear_rule not in CLEAR_RULES:
            raise ValueError("unknown clear rule %r" % clear_rule)


        self.fresh_install = fresh_install
        self.clear_rule = clear_rule
        self.stmt_once = stmt_once


        self.tried: set = set()
        self.rounds_this_period = 0
        self.exchange_time_this_period = 0.0
        self.entries: Dict[int, Entry] = {}
        self.cands: Dict[int, List[Candidate]] = {}


        self.neg: Dict[tuple, int] = {}
        self.budget = budget
        self.cand_slots = cand_slots
        self.quota_per_source = quota_per_source
        self.global_cands = global_cands
        self.global_per_source = global_per_source
        self.cand_ttl = cand_ttl
        self.reserve_frac = reserve_frac
        self.reserve_low_water = reserve_low_water
        self.neg_ttl = neg_ttl
        self.evict_on_failure = evict_on_failure


        self.displace = displace
        self.fair_slots = fair_slots
        self.schedule = schedule
        self.dup_rule = dup_rule
        self.neg_scope = neg_scope
        self.table = table
        self.spent = 0
        self.clock = 0


        self.arrivals = 0
        self.stats = Stats()
        self.rng = rng or random.Random(0)


        self.queues: Dict[str, Deque[Tuple[int, str, int]]] = {}
        self.active: Deque[str] = deque()


        self._n = 0
        self._per_source: Dict[str, int] = {}


    def authenticated_statement(self, node_id: int) -> Optional[Entry]:
        current = self.entries.get(node_id)
        if current is None and self.table is not None:
            current = self.table.waiting(node_id)
        return current

    def install_verified(self, node_id: int, endpoint: str, seq: int) -> str:
        outcome = self._write_verified(node_id, endpoint, seq)
        self.stats.promotions_succeeded += 1
        return outcome

    def _write_verified(self, node_id: int, endpoint: str, seq: int) -> str:
        entry = Entry(node_id, endpoint, seq, last_live=self.clock)
        if self.table is None:
            current = self.entries.get(node_id)
            if self.fresh_install and current is not None \
                    and current.seq >= seq:
                self.stats.table_stale += 1
                outcome = "stale"
            else:
                self.entries[node_id] = entry
                outcome = "assigned"
        else:
            outcome = self.table.install(self, entry)
        if self.clear_rule == "all":
            self.clear_identifier(node_id)
        else:
            held = self.authenticated_statement(node_id)
            upto = seq if held is None else max(seq, held.seq)
            self.clear_identifier(node_id, upto_seq=upto)
        return outcome

    def install(self, entry: Entry):
        if self.table is None:
            self.entries[entry.node_id] = entry
        else:
            self.table.seed(self, entry)

    def total_cands(self) -> int:
        return self._n

    def cands_from(self, source: str) -> int:
        return self._per_source.get(source, 0)

    def active_sources(self) -> int:
        return len({c.source for v in self.cands.values() for c in v})

    def neg_key(self, node_id: int, endpoint: str, seq: int, source: str):
        if self.neg_scope == "pair":
            return (node_id, endpoint)
        if self.neg_scope == "statement":
            return (node_id, endpoint, seq)
        return (node_id, endpoint, seq, source)

    def negatively_cached(self, node_id: int, endpoint: str, seq: int,
                          source: Optional[str] = None) -> bool:
        for key, expiry in self.neg.items():
            if expiry <= self.clock or key[0] != node_id or key[1] != endpoint:
                continue
            if len(key) >= 3 and key[2] != seq:
                continue
            if source is not None and len(key) == 4 and key[3] != source:
                continue
            return True
        return False

    def _is_duplicate(self, slots: List[Candidate], endpoint: str, seq: int,
                      source: str) -> bool:
        if self.dup_rule == "endpoint":
            return any(c.endpoint == endpoint for c in slots)
        return any(c.source == source and c.endpoint == endpoint
                   and c.seq == seq for c in slots)

    def _find(self, node_id: int, endpoint: str, seq: Optional[int] = None,
              source: Optional[str] = None) -> Optional[Candidate]:
        for c in self.cands.get(node_id, []):
            if c.endpoint != endpoint:
                continue
            if seq is not None and c.seq != seq:
                continue
            if source is not None and c.source != source:
                continue
            return c
        return None


    def insert_candidate(self, x: Candidate):
        self.cands.setdefault(x.node_id, []).append(x)
        self._n += 1
        self._per_source[x.source] = self._per_source.get(x.source, 0) + 1
        q = self.queues.get(x.source)
        if q is None:
            q = self.queues[x.source] = deque()
            self.active.append(x.source)
        q.append(x.qkey())

    def remove_candidate(self, x: Candidate):
        held = self.cands.get(x.node_id, [])
        rest = [c for c in held
                if not (c.source == x.source and c.statement() == x.statement())]
        removed = len(held) - len(rest)
        if removed:
            self._n -= removed
            left = self._per_source.get(x.source, 0) - removed
            if left > 0:
                self._per_source[x.source] = left
            else:
                self._per_source.pop(x.source, None)
        if rest:
            self.cands[x.node_id] = rest
        else:
            self.cands.pop(x.node_id, None)
        q = self.queues.get(x.source)
        key = x.qkey()
        if q and key in q:
            q.remove(key)
        if q is not None and not q:
            self.queues.pop(x.source, None)
            self.active.remove(x.source)

    def clear_identifier(self, node_id: int, upto_seq: Optional[int] = None):
        for y in list(self.cands.get(node_id, [])):
            if upto_seq is None or y.seq <= upto_seq:
                self.remove_candidate(y)
        if not self.cands.get(node_id):
            self.cands.pop(node_id, None)
    @staticmethod
    def _commits(node_id: int, answer) -> bool:
        alg, pk = answer[0], answer[1]
        return pk == "pk:%d" % node_id and alg is not None
    def select_contacts(self, target: int, alpha: int = 3):
        ranked = sorted(self.entries.values(),
                        key=lambda e: e.node_id ^ target)
        return [(e.node_id, e.endpoint) for e in ranked[:alpha]]

    def check_invariant(self) -> bool:
        references = [(s, k) for s, q in self.queues.items() for k in q]
        queued = set(references)
        held_list = [(c.source, c.qkey())
                     for v in self.cands.values() for c in v]
        held = set(held_list)
        ok = (queued == held and len(references) == len(held)
              and len(held_list) == len(held)
              and all(self.cands.values()) and all(self.queues.values())
              and len(self.active) == len(set(self.active))
              and set(self.active) == set(self.queues)
              and len(self.cands) <= self.total_cands()
              and len(self.queues) <= self.total_cands())
        if ok:
            scan: Dict[str, int] = {}
            for v in self.cands.values():
                for c in v:
                    scan[c.source] = scan.get(c.source, 0) + 1
            ok = (self._n == len(held_list) and scan == self._per_source)
        if ok and self.table is not None:
            ok = self.table.check_bounds(self)
        return ok

    def begin_period(self):
        self.clock += 1
        self.spent = 0
        self.tried = set()
        self.rounds_this_period = 0


        self.exchange_time_this_period = 0.0
        for key, expiry in list(self.neg.items()):
            if expiry <= self.clock:
                del self.neg[key]
    def expire(self):
        if self.evict_on_failure:
            return
        stale = [c for v in self.cands.values() for c in v
                 if self.clock - c.t_arr >= self.cand_ttl]
        for c in stale:
            self.remove_candidate(c)
        self.stats.expired += len(stale)


    def on_hint(self, node_id: int, endpoint: str, seq: int, source: str,
                honest: bool = False, alg: str = "ML-DSA-44") -> bool:
        if self.neg.get(self.neg_key(node_id, endpoint, seq, source), 0) \
                > self.clock:
            self.stats.dropped_negative += 1
            return False


        current = self.authenticated_statement(node_id)
        if current is not None and seq <= current.seq:
            self.stats.dropped_stale += 1
            return False


        slots = self.cands.get(node_id, [])
        if self._is_duplicate(slots, endpoint, seq, source):
            self.stats.dropped_duplicate += 1
            return False

        if self.evict_on_failure:
            if slots:
                self.stats.dropped_quota += 1
                return False
        elif not self.fair_slots:
            if self.cand_slots is not None and len(slots) >= self.cand_slots:
                self.stats.dropped_quota += 1
                return False
        else:
            n = self.total_cands()
            n_s = self.cands_from(source)
            general = int(self.global_cands * (1.0 - self.reserve_frac))
            if n >= self.global_cands or n_s >= self.global_per_source:
                self.stats.dropped_global += 1
                return False
            if n >= general and n_s >= self.reserve_low_water:
                self.stats.dropped_global += 1
                return False
            if sum(1 for c in slots if c.source == source) >= self.quota_per_source:
                self.stats.dropped_quota += 1
                return False
            if self.cand_slots is not None and len(slots) >= self.cand_slots:
                if self.displace == "age":
                    order = sorted(slots, key=lambda c: (
                        -sum(1 for d in slots if d.source == c.source),
                        c.t_seq))
                else:
                    order = sorted(slots, key=lambda c: (
                        not c.attempted,
                        -sum(1 for d in slots if d.source == c.source),
                        -c.t_seq))
                worst = order[0]
                if worst.source == source:
                    self.stats.dropped_quota += 1
                    return False
                self.remove_candidate(worst)

        self.arrivals += 1
        self.insert_candidate(
            Candidate(node_id, endpoint, seq, source, self.clock,
                      t_seq=self.arrivals))
        self.stats.admitted += 1
        return True


    def _next_candidate(self, busy=None) -> Optional[Candidate]:
        if not self.active:
            return None
        for _ in range(len(self.active)):
            source = self.active.popleft()
            self.active.append(source)
            for qkey in self.queues[source]:
                cand = self._find(qkey[0], qkey[1], qkey[2], source)
                assert cand is not None, \
                    "source queue contains an unheld candidate"
                if self._eligible(cand, busy):
                    return cand


        return None

    def _eligible(self, cand: Candidate, busy=None) -> bool:
        if self.stmt_once and cand.statement() in self.tried:
            return False
        if busy is None:
            return True
        return id(cand) not in busy and ("stmt",) + cand.statement() not in busy

    def _order_arrival(self):
        pending = [c for v in self.cands.values() for c in v]
        self.rng.shuffle(pending)
        pending.sort(key=lambda c: c.t_arr)
        return pending

    def modelled_exchange(self, responders: Dict[int, Responder],
                          controls_endpoint):
        def exchange(cand) -> bool:
            responder = responders.get(cand.node_id)
            if responder is None:
                return False
            channel_ok = controls_endpoint(cand.node_id, cand.endpoint)
            answer = responder.authorise_and_prove(cand, channel_ok)
            if answer is None:
                self.stats.responder_refusals += 1
                return False
            return self._commits(cand.node_id, answer)
        return exchange

    def modelled_liveness(self, responders: Dict[int, Responder],
                          controls_endpoint=None, reachable=None):
        if controls_endpoint is None:
            def controls_endpoint(nid, ep):
                return True
        if reachable is None:
            def reachable(nid, ep):
                return True
        def check(entry: Entry):
            responder = responders.get(entry.node_id)
            if responder is None or not reachable(entry.node_id, entry.endpoint):
                return None
            return responder.prove_liveness(
                entry.node_id, entry.endpoint,
                controls_endpoint(entry.node_id, entry.endpoint))
        return check
    def _select(self, picker, busy=None) -> Optional[Candidate]:
        if self.spent >= self.budget:
            return None
        cand = picker(busy) if busy is not None else picker()
        if cand is None:
            return None
        self.spent += 1
        cand.attempted = True
        if self.stmt_once:
            self.tried.add(cand.statement())
        self.stats.promotions_attempted += 1
        return cand

    def _apply(self, cand: Candidate, ok: bool):
        if ok:
            self._install_authenticated(cand)
            self.stats.promotions_succeeded += 1
        else:
            self.remove_candidate(cand)
            self.neg[self.neg_key(cand.node_id, cand.endpoint, cand.seq,
                                  cand.source)] = self.clock + self.neg_ttl
            if self.evict_on_failure:
                if cand.node_id in self.entries:
                    del self.entries[cand.node_id]
                    self.stats.entries_evicted_without_auth += 1

    def _install_authenticated(self, cand: Candidate) -> str:
        return self._write_verified(cand.node_id, cand.endpoint, cand.seq)


    def make_picker(self):
        if self.schedule not in ("arrival", "fifo"):
            return self._next_candidate
        if self.schedule == "arrival":
            queue = self._order_arrival()
        else:
            queue = sorted((c for v in self.cands.values() for c in v),
                           key=lambda c: c.t_seq)

        def picker(busy=None):
            while queue:
                cand = queue.pop(0)
                if not (cand.node_id in self.cands and any(
                        c is cand for c in self.cands[cand.node_id])):
                    continue
                if not self._eligible(cand, busy):
                    continue
                return cand
            return None
        return picker

    def max_rounds(self, concurrency: int) -> int:
        return -(-self.budget // max(1, concurrency))

    def form_round(self, picker, width: int) -> List[Candidate]:
        busy, batch = set(), []
        while len(batch) < width:
            cand = self._select(picker, busy)
            if cand is None:
                break
            busy.add(id(cand))
            busy.add(("stmt",) + cand.statement())
            batch.append(cand)
        if batch:
            self.rounds_this_period += 1
            self.stats.rounds += 1
            self.stats.max_rounds_in_period = max(
                self.stats.max_rounds_in_period, self.rounds_this_period)
        return batch
    def finish_round(self, batch: List[Candidate], results):
        for cand, ok in zip(batch, results):
            held = any(c is cand for c in self.cands.get(cand.node_id, []))
            if ok and not held:
                cur = self.authenticated_statement(cand.node_id)
                if cur is not None and cur.seq >= cand.seq:
                    continue
            self._apply(cand, bool(ok))

    def run_promotions(self, responders: Dict[int, Responder] = None,
                       controls_endpoint=None, exchange=None,
                       concurrency: int = 1):
        if controls_endpoint is None:
            def controls_endpoint(nid, ep):
                return True
        if exchange is None:
            exchange = self.modelled_exchange(responders or {},
                                              controls_endpoint)
        picker = self.make_picker()
        if concurrency <= 1:
            while True:
                cand = self._select(picker)
                if cand is None:
                    break
                self._apply(cand, bool(exchange(cand)))
        else:
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                self._promotion_rounds(pool, picker, exchange, concurrency)
        if self.spent >= self.budget:
            self.stats.dropped_budget += 1

    def _promotion_rounds(self, pool, picker, exchange, concurrency: int):
        limit = self.max_rounds(concurrency) if self.stmt_once else self.budget
        for _ in range(limit):
            batch = self.form_round(picker, concurrency)
            if not batch:
                break
            t0 = time.perf_counter()
            results = list(pool.map(lambda c: bool(exchange(c)), batch))
            self.exchange_time_this_period += time.perf_counter() - t0
            self.finish_round(batch, results)
    def run_maintenance(self, check, budget: int, concurrency: int = 1):
        if self.table is None:
            return []
        chosen = [(i, self.entries[i]) for i in self.table.next_checks(self, budget)
                  if i in self.entries]
        snaps = [(i, BucketTable.snapshot(e)) for i, e in chosen]
        if concurrency > 1 and len(snaps) > 1:
            with ThreadPoolExecutor(max_workers=min(concurrency, len(snaps))) as pool:
                answers = list(pool.map(lambda s: check(s[1]), snaps))
        else:
            answers = [check(s) for _, s in snaps]
        return [(i, self.table.on_check(self, i, a, snapshot=s))
                for (i, s), a in zip(snaps, answers)]

    def run_period(self, exchange, check=None, concurrency: int = 1,
                   maint_budget: int = 0, maint_concurrency: Optional[int] = None):
        picker = self.make_picker()
        chosen = []
        if self.table is not None and check is not None and maint_budget > 0:
            chosen = [(i, BucketTable.snapshot(self.entries[i]))
                      for i in self.table.next_checks(self, maint_budget)
                      if i in self.entries]
        width = max(1, concurrency)
        mwidth = maint_concurrency or max(1, len(chosen))
        outcomes = []
        with ThreadPoolExecutor(max_workers=width + mwidth) as pool:
            futures = [pool.submit(check, snap) for _, snap in chosen]
            self._promotion_rounds(pool, picker, exchange, width)
            t0 = time.perf_counter()
            answers = [fut.result() for fut in futures]
            self.exchange_time_this_period += time.perf_counter() - t0
            for (i, snap), a in zip(chosen, answers):
                outcomes.append((i, self.table.on_check(
                    self, i, a, snapshot=snap)))
        if self.spent >= self.budget:
            self.stats.dropped_budget += 1
        return outcomes
