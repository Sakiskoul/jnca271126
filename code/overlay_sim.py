import argparse
import csv
import json
import os
import random

from Crypto.Hash import keccak

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")

K_BUCKET = 16
ALPHA = 3
ID_BITS = 256


def node_id(seed: bytes) -> int:
    h = keccak.new(digest_bits=256)
    h.update(seed)
    return int.from_bytes(h.digest(), "big")


def log_distance(a: int, b: int) -> int:
    d = a ^ b
    return d.bit_length()

class Table:
    def __init__(self, owner: int, k: int = K_BUCKET):
        self.owner = owner
        self.k = k
        self.buckets = {}

    def entries(self):
        return [x for b in self.buckets.values() for x in b]

    def size(self):
        return sum(len(b) for b in self.buckets.values())

    def see(self, other: int, alive_check) -> bool:
        if other == self.owner:
            return False
        idx = log_distance(self.owner, other)
        bucket = self.buckets.setdefault(idx, [])
        if other in bucket:
            bucket.remove(other)
            bucket.append(other)
            return True
        if len(bucket) < self.k:
            bucket.append(other)
            return True
        incumbent = bucket[0]
        if alive_check(incumbent):
            bucket.remove(incumbent)
            bucket.append(incumbent)
            return False
        bucket.pop(0)
        bucket.append(other)
        return True

    def closest(self, target: int, count: int):
        return sorted(self.entries(), key=lambda x: x ^ target)[:count]

    def takeover(self, ids):
        return sum(1 for i in ids if i in self.entries())


class Network:
    def __init__(self, n_nodes: int, n_boot: int, seed: int,
                 k: int = K_BUCKET, alpha: int = ALPHA):
        self.rng = random.Random(seed)
        self.k, self.alpha = k, alpha
        self.ids = [node_id(self.rng.randbytes(32)) for _ in range(n_nodes)]
        self.alive = set(self.ids)
        self.bootstrap = self.ids[:n_boot]
        self.tables = {i: Table(i, k) for i in self.ids}
        self.adversarial = set()


    def is_alive(self, node: int) -> bool:
        return node in self.alive

    def bootstrap_all(self, lookups_per_node: int = 8):
        for me in self.ids:
            for b in self.bootstrap:
                self.tables[me].see(b, self.is_alive)
            self.lookup(me, me)
            for _ in range(lookups_per_node):
                self.lookup(me, node_id(self.rng.randbytes(32)))


    def neighbours(self, holder: int, target: int, capacity: int):
        if holder in self.adversarial:
            return [x for x in self.adversarial if x != holder][:capacity]
        return self.tables[holder].closest(target, capacity)

    def lookup(self, origin: int, target: int, capacity: int = K_BUCKET,
               learn: bool = True, max_rounds: int = 64):
        table = self.tables[origin]
        frontier = table.closest(target, self.alpha)
        if not frontier:
            frontier = [b for b in self.bootstrap if b != origin][:self.alpha]
        seen, contacted, rounds, queries = set(frontier), [], 0, 0
        best = frontier[:]
        while rounds < max_rounds:
            rounds += 1
            fresh = []
            for holder in frontier:
                if not self.is_alive(holder) and holder not in self.adversarial:
                    continue
                queries += 1
                contacted.append(holder)


                if holder not in self.adversarial and holder in self.tables:
                    self.tables[holder].see(origin, self.is_alive)
                for cand in self.neighbours(holder, target, capacity):
                    if cand not in seen:
                        seen.add(cand)
                        fresh.append(cand)
                        if learn:
                            table.see(cand, self.is_alive)
            pool = sorted(seen, key=lambda x: x ^ target)[:self.k]
            if not fresh or pool == best:
                best = pool
                break
            best = pool
            frontier = [x for x in pool if x not in contacted][:self.alpha]
            if not frontier:
                break
        return best, rounds, queries, contacted


def recovering_attack(net: Network, victim: int, budget: int):
    table = net.tables[victim]
    disclosed = []
    for idx in sorted(table.buckets):
        disclosed.extend(table.buckets[idx])
    targets = disclosed[:budget]
    net.adversarial.update(targets)
    return {
        "disclosed": len(disclosed),
        "queries_to_disclose": len(table.buckets),
        "captured": len(targets),
        "table_size": table.size(),
        "captured_fraction": len(targets) / max(1, table.size()),
    }


def minting_attack(net: Network, victim: int, budget: int, rounds: int,
                   churn_per_round: float):
    table = net.tables[victim]
    minted = []
    for _ in range(budget):
        i = node_id(net.rng.randbytes(32))
        minted.append(i)
        net.tables[i] = Table(i, net.k)
    net.adversarial.update(minted)
    net.alive.update(minted)

    trace = []
    honest = [x for x in net.ids if x != victim]
    for r in range(rounds):
        leaving = net.rng.sample(honest, int(len(honest) * churn_per_round))
        net.alive.difference_update(leaving)
        for cand in minted:
            table.see(cand, net.is_alive)
        net.alive.update(leaving)
        entries = table.entries()
        captured = sum(1 for x in entries if x in net.adversarial)
        trace.append({
            "round": r + 1,
            "captured": captured,
            "table_size": len(entries),
            "captured_fraction": captured / max(1, len(entries)),
        })
    return trace

def lookup_capture_rate(net: Network, victim: int, trials: int, rng):
    captured = 0
    for _ in range(trials):
        target = node_id(rng.randbytes(32))
        _, _, _, contacted = net.lookup(victim, target, learn=False)
        if contacted and all(c in net.adversarial for c in contacted):
            captured += 1
    return captured / trials


def e1_budget_sweep(args):
    rows = []
    for trial in range(args.trials):
        base = Network(args.nodes, args.boot, seed=args.seed + trial)
        base.bootstrap_all()
        victim = base.ids[args.boot + trial]
        m = base.tables[victim].size()
        for frac in (0.1, 0.25, 0.5, 0.75, 0.9, 1.0):
            q = max(1, int(frac * m))

            net = Network(args.nodes, args.boot, seed=args.seed + trial)
            net.bootstrap_all()
            info = recovering_attack(net, victim, q)
            rec_rate = lookup_capture_rate(net, victim, args.lookups,
                                           random.Random(args.seed + trial))

            net2 = Network(args.nodes, args.boot, seed=args.seed + trial)
            net2.bootstrap_all()
            trace = minting_attack(net2, victim, q, args.rounds, args.churn)
            mint_frac = trace[-1]["captured_fraction"]
            mint_rate = lookup_capture_rate(net2, victim, args.lookups,
                                            random.Random(args.seed + trial))

            rows.append({
                "trial": trial, "table_size": m, "budget": q,
                "budget_fraction": frac,
                "rec_captured_fraction": round(info["captured_fraction"], 4),
                "rec_lookup_capture": round(rec_rate, 4),
                "rec_disclosure_queries": info["queries_to_disclose"],
                "mint_captured_fraction": round(mint_frac, 4),
                "mint_lookup_capture": round(mint_rate, 4),
                "mint_rounds": args.rounds, "churn_per_round": args.churn,
            })
            print(f"  trial {trial} q={q:<4} recovering cap="
                  f"{info['captured_fraction']:.2f} lookup={rec_rate:.2f} | "
                  f"minting cap={mint_frac:.2f} lookup={mint_rate:.2f}")
    return rows


def e3_bootstrap(args):
    rows = []
    for trial in range(args.trials):
        net = Network(args.nodes, args.boot, seed=args.seed + trial)
        net.bootstrap_all()
        for captured in range(0, args.boot + 1):
            n2 = Network(args.nodes, args.boot, seed=args.seed + trial)
            n2.bootstrap_all()
            n2.adversarial.update(n2.bootstrap[:captured])


            joiner = node_id(random.Random(args.seed + 10 ** 6 + trial).randbytes(32))
            assert joiner not in n2.tables, "joiner collides with an existing node"
            n2.tables[joiner] = Table(joiner, n2.k)
            n2.alive.add(joiner)
            rate = lookup_capture_rate(n2, joiner, args.lookups,
                                       random.Random(args.seed + trial + 7))
            rows.append({
                "trial": trial, "bootstrap_size": args.boot,
                "captured_bootstrap": captured,
                "joiner_lookup_capture": round(rate, 4),
            })
            print(f"  trial {trial} bootstrap {captured}/{args.boot} "
                  f"-> joiner capture {rate:.2f}")
    return rows


class IdealOverlay:
    def __init__(self, n_nodes: int, seed: int, k: int = K_BUCKET,
                 alpha: int = ALPHA):
        import numpy as np
        self.np = np
        rng = np.random.default_rng(seed)
        ids = rng.integers(0, 2 ** 63 - 1, size=n_nodes, dtype=np.int64)
        self.ids = np.unique(ids).astype(np.uint64)
        self.k, self.alpha = k, alpha
        self._tables = {}
    def table(self, holder):
        cached = self._tables.get(int(holder))
        if cached is not None:
            return cached
        np = self.np
        dist = self.ids ^ np.uint64(holder)
        order = np.argsort(dist)
        klass = np.zeros(len(self.ids), dtype=np.int64)
        d = dist[order]
        for i, v in enumerate(d):
            klass[i] = int(v).bit_length()
        keep, counts = [], {}
        for pos, cls in zip(order, klass):
            if cls == 0:
                continue
            c = counts.get(cls, 0)
            if c < self.k:
                keep.append(self.ids[pos])
                counts[cls] = c + 1
        tab = np.array(keep, dtype=np.uint64)
        self._tables[int(holder)] = tab
        return tab

    def neighbours(self, holder, target, capacity):
        np = self.np
        tab = self.table(holder)
        if len(tab) == 0:
            return []
        d = tab ^ np.uint64(target)
        idx = np.argsort(d)[:capacity]
        return [int(x) for x in tab[idx]]

    def lookup(self, origin, target, capacity, max_rounds: int = 64):
        frontier = self.neighbours(origin, target, self.alpha)
        seen, contacted, rounds, queries = set(frontier), set(), 0, 0
        best = None
        while frontier and rounds < max_rounds:
            rounds += 1
            fresh = []
            for holder in frontier:
                queries += 1
                contacted.add(holder)
                for cand in self.neighbours(holder, target, capacity):
                    if cand not in seen:
                        seen.add(cand)
                        fresh.append(cand)
            pool = sorted(seen, key=lambda x: x ^ target)[:self.k]
            if not fresh or pool == best:
                break
            best = pool
            frontier = [x for x in pool if x not in contacted][:self.alpha]
        return rounds, queries


def e4_capacity(args):
    import math
    rows = []
    for trial in range(args.trials):
        net = IdealOverlay(args.e4_nodes, seed=args.seed + trial)
        rng = random.Random(args.seed + 1000 + trial)
        n = len(net.ids)
        origins = [int(net.ids[rng.randrange(n)]) for _ in range(args.e4_lookups)]
        targets = [rng.getrandbits(63) for _ in range(args.e4_lookups)]
        for rho in (2, 4, 8, 16):
            rounds_acc = queries_acc = 0
            for origin, target in zip(origins, targets):
                r, q = net.lookup(origin, target, capacity=rho)
                rounds_acc += r
                queries_acc += q
            mean_rounds = rounds_acc / len(origins)
            rows.append({
                "trial": trial, "nodes": n, "capacity": rho,
                "mean_rounds": round(mean_rounds, 3),
                "mean_queries": round(queries_acc / len(origins), 3),
                "predicted_rounds": round(math.log2(n) / math.log2(rho), 3),
            })
            print(f"  trial {trial} rho={rho:<3} rounds={mean_rounds:.2f} "
                  f"(predicted {math.log2(n)/math.log2(rho):.2f}) "
                  f"queries={queries_acc/len(origins):.2f}")
    return rows


def e5_convergence(args):
    rows = []
    for trial in range(args.trials):
        for rho in (1, 2, 4, 8, 16):
            net = Network(args.nodes, args.boot, seed=args.seed + trial)
            net.bootstrap_all()
            rng = random.Random(args.seed + 5000 + trial)
            joiner = node_id(random.Random(args.seed + 10 ** 6 + trial).randbytes(32))
            net.tables[joiner] = Table(joiner, net.k)
            net.alive.add(joiner)
            for b in net.bootstrap:
                net.tables[joiner].see(b, net.is_alive)
            for step in range(1, args.converge_steps + 1):
                net.lookup(joiner, node_id(rng.randbytes(32)),
                           capacity=rho, learn=True)
                rows.append({
                    "trial": trial, "capacity": rho, "lookups": step,
                    "table_size": net.tables[joiner].size(),
                    "records_received": step * net.alpha * rho,
                })
            final = net.tables[joiner].size()
            print(f"  trial {trial} rho={rho:<3} table after "
                  f"{args.converge_steps} lookups = {final}")
    return rows


def write(rows, name):
    path = os.path.join(RESULTS, name)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {path} ({len(rows)} rows)")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--nodes", type=int, default=2000)
    p.add_argument("--boot", type=int, default=8)
    p.add_argument("--trials", type=int, default=5)
    p.add_argument("--lookups", type=int, default=40)
    p.add_argument("--rounds", type=int, default=20)
    p.add_argument("--churn", type=float, default=0.05)
    p.add_argument("--converge-steps", type=int, default=30)
    p.add_argument("--e4-nodes", type=int, default=16384)
    p.add_argument("--e4-lookups", type=int, default=60)
    p.add_argument("--seed", type=int, default=20260728)
    args = p.parse_args()
    os.makedirs(RESULTS, exist_ok=True)

    print("E1 budget sweep")
    write(e1_budget_sweep(args), "sim_budget_sweep.csv")
    print("\nE3 bootstrap capture")
    write(e3_bootstrap(args), "sim_bootstrap.csv")
    print("\nE4 response capacity")
    write(e4_capacity(args), "sim_capacity.csv")
    print("\nE5 table convergence")
    write(e5_convergence(args), "sim_convergence.csv")

    with open(os.path.join(RESULTS, "sim_params.json"), "w") as f:
        json.dump(vars(args) | {"k_bucket": K_BUCKET, "alpha": ALPHA,
                                "id_bits": ID_BITS}, f, indent=2)


if __name__ == "__main__":
    main()
