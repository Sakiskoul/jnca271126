import argparse
import csv
import hashlib
import itertools
import json
import math
import random
from collections import deque
from pathlib import Path

from hermes_state import Entry, PromotionMachine

ROOT = Path(__file__).resolve().parent.parent
CSV_PATH = ROOT / "results" / "dynamic_admission.csv"
JSON_PATH = ROOT / "results" / "dynamic_admission.json"
SEEDS = (17, 29, 43)
FIELDS = [
    "experiment", "variant", "pattern", "classes", "budget", "q",
    "source_lifetime", "initial_phase", "seed", "horizon_periods",
    "predicted_bound", "observed_mbar", "attempted", "delay_periods",
    "attempt_index", "within_bound", "honest_retained", "total_attempts",
    "peak_candidates", "peak_id_containers", "peak_source_queues",
    "peak_scheduler_refs", "peak_negative_entries", "rejected_identifiers",
    "final_candidates", "final_id_containers", "final_source_queues",
    "final_scheduler_refs", "final_negative_entries",
]


class HistoricalRingMachine(PromotionMachine):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.ring = []
        self.cursor = 0

    def on_hint(self, node_id, endpoint, seq, source, **kwargs):
        self.cands.setdefault(node_id, [])
        return super().on_hint(node_id, endpoint, seq, source, **kwargs)

    def insert_candidate(self, candidate):
        self.cands.setdefault(candidate.node_id, []).append(candidate)
        queue = self.queues.setdefault(candidate.source, deque())
        queue.append((candidate.node_id, candidate.endpoint))
        if candidate.source not in self.ring:
            self.ring.append(candidate.source)

    def remove_candidate(self, candidate):
        rest = [item for item in self.cands.get(candidate.node_id, [])
                if item.endpoint != candidate.endpoint]
        if rest:
            self.cands[candidate.node_id] = rest
        else:
            self.cands.pop(candidate.node_id, None)
        queue = self.queues.get(candidate.source)
        key = (candidate.node_id, candidate.endpoint)
        if queue and key in queue:
            queue.remove(key)

    def _next_candidate(self):
        if not self.ring:
            return None
        for _ in range(len(self.ring)):
            self.cursor = (self.cursor + 1) % len(self.ring)
            queue = self.queues.get(self.ring[self.cursor])
            while queue:
                node_id, endpoint = queue.popleft()
                candidate = self._find(node_id, endpoint)
                if candidate is not None:
                    return candidate
        return None


    def total_cands(self):
        return sum(len(v) for v in self.cands.values())

    def cands_from(self, source):
        return sum(1 for v in self.cands.values() for c in v
                   if c.source == source)

    def check_invariant(self):
        queued = {(source, key) for source, queue in self.queues.items()
                  for key in queue}
        held = {(item.source, (item.node_id, item.endpoint))
                for slots in self.cands.values() for item in slots}
        return queued == held


def counts(machine):
    return dict(candidates=machine.total_cands(),
                id_containers=len(machine.cands),
                source_queues=len(machine.queues),
                scheduler_refs=len(machine.ring) if hasattr(machine, "ring")
                else len(machine.active),
                negative_entries=len(machine.neg))


def empty_row():
    return dict.fromkeys(FIELDS, "")


def simulate(machine_type, variant, classes, budget, ahead, pattern,
             lifetime, phase, seed):
    rng = random.Random(seed)
    bound = math.ceil((ahead + 1) * classes / budget)
    horizon = max(8, 3 * bound)
    machine = machine_type(budget=budget, cand_slots=4,
                           quota_per_source=4, global_cands=128,
                           global_per_source=32, reserve_frac=0.0,
                           cand_ttl=horizon + 1, neg_ttl=3)
    machine.install(Entry(7, "incumbent", 1))
    serial = [1000]
    attempts = []
    target_attempt = [None]
    target_period = [None]
    now = [0]
    peak = counts(machine)
    observed_mbar = [0]

    def sample():
        current = counts(machine)
        for key, value in current.items():
            peak[key] = max(peak[key], value)
        observed_mbar[0] = max(observed_mbar[0], machine.active_sources())
        assert machine.active_sources() <= classes
        assert machine.total_cands() <= machine.global_cands
        assert len(machine.neg) <= budget * machine.neg_ttl
        if variant == "active-deque":
            assert current["id_containers"] <= current["candidates"]
            assert current["source_queues"] <= current["candidates"]
            assert current["scheduler_refs"] <= current["candidates"]
        assert machine.check_invariant()

    def add_attacker():
        serial[0] += 1
        label = "attacker-%d-%08x" % (serial[0], rng.getrandbits(32))
        assert machine.on_hint(serial[0], label, 2, label)

    def add_honest():
        for index in range(ahead):
            assert machine.on_hint(index, "preceding-%d" % index, 2, "honest")
        assert machine.on_hint(7, "honest-update", 2, "honest")

    initial = ["honest"] + ["attacker"] * (classes - 1)
    if phase == "random":
        rng.shuffle(initial)
    for kind in initial:
        if kind == "honest":
            add_honest()
        else:
            add_attacker()
    sample()

    def replace_attackers():
        for slots in list(machine.cands.values()):
            for item in list(slots):
                if item.source != "honest":
                    machine.remove_candidate(item)
        for _ in range(classes - 1):
            add_attacker()
        sample()

    def exchange(candidate):
        attempts.append(candidate.node_id)
        machine.remove_candidate(candidate)
        if candidate.node_id == 7:
            target_attempt[0] = len(attempts)
            target_period[0] = now[0] + 1
            return True
        if pattern == "between-attempts" and len(attempts) % lifetime == 0:
            replace_attackers()
        sample()
        return False

    for period in range(horizon):
        now[0] = period
        machine.begin_period()
        if pattern == "before-period" and period and period % lifetime == 0:
            replace_attackers()
        sample()
        machine.run_promotions(exchange=exchange)
        machine.expire()
        sample()
        if target_attempt[0] is not None:
            break

    attempted = int(target_attempt[0] is not None)
    within_bound = int(attempted and target_period[0] <= bound)
    if variant == "active-deque":
        assert within_bound
        assert target_attempt[0] <= (ahead + 1) * classes
        assert machine.entries[7].endpoint == "honest-update"
    elif not attempted:
        assert machine.entries[7].endpoint == "incumbent"
        assert machine._find(7, "honest-update") is not None
    row = empty_row()
    row.update(experiment="source-churn", variant=variant, pattern=pattern,
               classes=classes, budget=budget, q=ahead,
               source_lifetime=lifetime, initial_phase=phase, seed=seed,
               horizon_periods=horizon, predicted_bound=bound,
               observed_mbar=observed_mbar[0], attempted=attempted,
               delay_periods=target_period[0] or "",
               attempt_index=target_attempt[0] or "", within_bound=within_bound,
               honest_retained=int(machine._find(7, "honest-update") is not None),
               total_attempts=len(attempts))
    row.update({"peak_" + key: value for key, value in peak.items()})
    row.update({"final_" + key: value for key, value in counts(machine).items()})
    return row


def rejected_memory(machine_type, variant, rejected):
    machine = machine_type(budget=1, global_cands=1, reserve_frac=0.0)
    assert machine.on_hint(0, "held", 1, "holder")
    for node in range(1, rejected + 1):
        assert not machine.on_hint(node, "reject-%d" % node, 1,
                                   "reject-source-%d" % node)
    assert machine.stats.dropped_global == rejected
    row = empty_row()
    row.update(experiment="rejected-identifiers", variant=variant,
               rejected_identifiers=rejected, budget=1)
    current = counts(machine)
    row.update({"peak_" + key: value for key, value in current.items()})
    row.update({"final_" + key: value for key, value in current.items()})
    if variant == "active-deque":
        assert current["id_containers"] == current["candidates"] == 1
    else:
        assert current["id_containers"] == rejected + 1
    return row


def generate():
    rows = []
    variants = ((HistoricalRingMachine, "historical-ring"),
                (PromotionMachine, "active-deque"))
    configurations = itertools.product((2, 4, 8, 16), (1, 4), (0, 3),
                                       ("static", "before-period", "between-attempts"),
                                       ("head", "random"), SEEDS)
    for classes, budget, ahead, pattern, phase, seed in configurations:
        for lifetime in ((0,) if pattern == "static" else (1, 3)):
            for machine_type, variant in variants:
                rows.append(simulate(machine_type, variant, classes, budget,
                                     ahead, pattern, lifetime, phase, seed))
    for machine_type, variant in variants:
        sizes = (1000, 10000) if variant == "historical-ring" \
            else (1000, 10000, 100000)
        for rejected in sizes:
            rows.append(rejected_memory(machine_type, variant, rejected))
    return rows


def summary(rows):
    groups = []
    for variant in ("historical-ring", "active-deque"):
        for pattern in ("static", "before-period", "between-attempts"):
            subset = [row for row in rows if row["experiment"] == "source-churn"
                      and row["variant"] == variant and row["pattern"] == pattern]
            delays = [row["delay_periods"] for row in subset if row["attempted"]]
            groups.append(dict(variant=variant, pattern=pattern, runs=len(subset),
                               attempted=sum(row["attempted"] for row in subset),
                               within_bound=sum(row["within_bound"] for row in subset),
                               max_successful_delay=max(delays) if delays else None,
                               peak_source_queues=max(row["peak_source_queues"]
                                                      for row in subset),
                               peak_scheduler_refs=max(row["peak_scheduler_refs"]
                                                       for row in subset)))
    return dict(schema_version=1, seeds=list(SEEDS),
                measurement="deterministic state-machine object counts and attempt order",
                scope="conditional on retained admission, bounded active classes and complete budgets",
                candidate_lifetime="horizon+1, so a pending target cannot expire during observation",
                no_network_or_allocator_byte_measurement=True,
                source_churn_rows=sum(row["experiment"] == "source-churn" for row in rows),
                rejected_identifier_rows=sum(row["experiment"] == "rejected-identifiers"
                                             for row in rows), groups=groups)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rows = generate()
    report = summary(rows)
    if args.check:
        with CSV_PATH.open(newline="", encoding="utf-8") as handle:
            stored = list(csv.DictReader(handle))
        expected = [{key: str(row[key]) for key in FIELDS} for row in rows]
        assert stored == expected, "CSV differs from reproduced rows"
        assert json.loads(JSON_PATH.read_text(encoding="utf-8")) == report
        print("Verified %d rows against deterministic reproduction" % len(rows))
    else:
        CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
        with CSV_PATH.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        JSON_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("Wrote %d raw rows to %s" % (len(rows), CSV_PATH))
    for group in report["groups"]:
        print("%(variant)s %(pattern)s: %(attempted)d/%(runs)d attempted, "
              "%(within_bound)d within bound, peak source metadata "
              "%(peak_source_queues)d/%(peak_scheduler_refs)d" % group)
    print("CSV SHA256", hashlib.sha256(CSV_PATH.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
