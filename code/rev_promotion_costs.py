import argparse
import asyncio
import csv
import math
import os
import socket
import statistics as st
import threading
import time

import random

import enr
import hermes_net as net
import kem_auth
from hermes_session import Responder, encode_hint, frame, pack_fields, read_frame, unpack_fields
from hermes_state import REVISED, Announcement, BucketTable, Entry, PromotionMachine
from nodes_message import message_size

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")
LOOP = "127.0.0.1"
TAU = 1.5
ROUND_RULE = dict(REVISED, stmt_once=False, clear_rule="all", fresh_install=False)


class Loop:
    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def call(self, coro, timeout=30.0):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    def close(self):
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=5)


async def silent_server():
    held = []

    async def handle(r, w):
        held.append(w)
        await asyncio.sleep(3600)
    server = await asyncio.start_server(handle, LOOP, 0)
    return server, server.sockets[0].getsockname()[1]


def closed_port():
    s = socket.socket()
    s.bind((LOOP, 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def corrupting_proxy(target_port):
    async def handle(cr, cw):
        try:
            kind, body = await read_frame(cr)
            sr, sw = await asyncio.open_connection(LOOP, target_port)
            sw.write(frame(kind, body))
            await sw.drain()
            kind2, body2 = await read_frame(sr)
            alg, pk, ct, proof = unpack_fields(body2, 4)
            proof = bytes([proof[0] ^ 1]) + proof[1:]
            cw.write(frame(kind2, pack_fields(alg, pk, ct, proof)))
            await cw.drain()
            sw.close()
        except Exception:
            pass
        finally:
            cw.close()
    server = await asyncio.start_server(handle, LOOP, 0)
    return server, server.sockets[0].getsockname()[1]


def delivery_and_admission(n=20000):
    ident = enr.HermesIdentity("ML-DSA-44")
    rec = ident.build(ip="203.0.113.7", udp=30303, tcp=30303, seq=5)
    blob = rec.encode()
    per_packet = 0
    while message_size(len(blob), per_packet + 1) <= 1193:
        per_packet += 1
    framing = (message_size(len(blob), per_packet) + 87) / per_packet - len(blob)
    m = PromotionMachine(budget=16, **REVISED)
    for i in range(64):
        m.install(Entry(i, "ep-%d" % i, 10))
    outcomes = {"decode": [], "admitted": [], "stale": [], "duplicate": [],
                "global": []}
    for i in range(n):
        t = time.perf_counter()
        nid, ep, seq = enr.HermesIdentity.parse_hint(enr.Record.decode(blob))
        outcomes["decode"].append(time.perf_counter() - t)
        t = time.perf_counter()
        m.on_hint(i % 64, "cand-%d" % i, 11 + i, "s-%d" % (i % 8))
        outcomes["admitted" if m.stats.admitted else "global"].append(time.perf_counter() - t)
        t = time.perf_counter()
        m.on_hint(i % 64, "x", 1, "s")
        outcomes["stale"].append(time.perf_counter() - t)
        m.clear_identifier(i % 64)
    m2 = PromotionMachine(budget=16, **REVISED)
    m2.install(Entry(1, "old", 1))
    m2.on_hint(1, "new", 2, "a")
    for i in range(n):
        t = time.perf_counter()
        m2.on_hint(1, "new", 2, "a")
        outcomes["duplicate"].append(time.perf_counter() - t)
    rows = [dict(event="hint delivery", variant="bytes on the wire per hint",
                 median_us="", bytes=round(len(blob) + framing, 1),
                 note="%d hints per 1280-byte packet" % per_packet)]
    for k in ("decode", "admitted", "stale", "duplicate"):
        xs = outcomes[k]
        rows.append(dict(event="admission" if k != "decode" else "hint delivery",
                         variant=k, median_us=round(1e6 * st.median(xs), 2),
                         bytes=0, note="CPU per hint, %d samples" % len(xs)))
    return rows


async def promotions(trials):
    responders = {a: Responder(a, seq=5) for a in ("ML-DSA-44", "ML-DSA-65", "Falcon-512")}
    servers = []
    ports = {}
    for a, r in responders.items():
        s, p, _ = await net.run_node_folded(r, host=LOOP)
        r.endpoint = "%s:%d" % (LOOP, p)
        servers.append(s)
        ports[a] = p
    kresp = kem_auth.KemResponder(seq=5)
    ks, kport, _ = await kem_auth.run_responder(kresp)
    servers.append(ks)
    silent, sport = await silent_server()
    servers.append(silent)
    cp, cport = await corrupting_proxy(ports["ML-DSA-44"])
    servers.append(cp)
    dead = closed_port()
    bytes_of = {a: net.handshake_bytes_folded(r)["total"] for a, r in responders.items()}
    live_bytes = net.liveness_bytes_folded(responders["ML-DSA-44"])
    rows = []
    variants = ["ok ML-DSA-44", "ok ML-DSA-65", "ok Falcon-512", "ok KEM-auth",
                "fail refused", "fail corrupted proof", "fail closed port",
                "fail silent (tau=1.5s)", "ok liveness check",
                "fail liveness check, silent"]
    for t in range(trials):
        for j in range(len(variants)):
            v = variants[(t + j) % len(variants)]
            r44 = responders["ML-DSA-44"]
            counters = {}
            if v.startswith("ok ") and v not in ("ok KEM-auth", "ok liveness check"):
                a = v[3:]
                r = responders[a]
                ok, el, d = await net.promote_folded(b"\x01" * 32, r.node_id, r.endpoint,
                                                     r.seq, LOOP, ports[a], timeout=3)
                b = bytes_of[a]
            elif v == "ok KEM-auth":
                ok, el, d = await kem_auth.promote(b"\x01" * 32, kresp.node_id, kresp.endpoint,
                                                   kresp.seq, LOOP, kport, counters=counters)
                b = counters.get("up", 0) + counters.get("down", 0)
            elif v == "fail refused":
                ok, el, d = await net.promote_folded(b"\x01" * 32, r44.node_id, r44.endpoint,
                                                     r44.seq + 1, LOOP, ports["ML-DSA-44"], timeout=3)
                hello = len(frame(net.HELLO1, pack_fields(b"\x00" * 32, b"\x00" * 32,
                                                          encode_hint(r44.node_id, r44.endpoint, 6),
                                                          b"\x00" * net.EK_BYTES)))
                b = hello + 5
            elif v == "fail corrupted proof":
                ok, el, d = await net.promote_folded(b"\x01" * 32, r44.node_id, r44.endpoint,
                                                     r44.seq, LOOP, cport, timeout=3)
                b = bytes_of["ML-DSA-44"]
            elif v == "fail closed port":
                ok, el, d = await net.promote_folded(b"\x01" * 32, r44.node_id, "%s:%d" % (LOOP, dead),
                                                     r44.seq, LOOP, dead, timeout=TAU)
                b = 0
            elif v == "fail silent (tau=1.5s)":
                ok, el, d = await net.promote_folded(b"\x01" * 32, r44.node_id, "%s:%d" % (LOOP, sport),
                                                     r44.seq, LOOP, sport, timeout=TAU)
                b = bytes_of["ML-DSA-44"] - 4850
            elif v == "ok liveness check":
                live, el, d = await net.check_liveness_folded(
                    b"\x01" * 32, r44.node_id, r44.endpoint, LOOP, ports["ML-DSA-44"],
                    timeout=TAU)
                ok = live is not None and live[2] == r44.seq
                b = live_bytes["total"]
            else:
                live, el, d = await net.check_liveness_folded(
                    b"\x01" * 32, r44.node_id, "%s:%d" % (LOOP, sport), LOOP, sport,
                    timeout=TAU)
                ok = False
                b = live_bytes["request"]
            rows.append(dict(trial=t, variant=v, ok=int(ok), detail=d,
                             elapsed_ms=round(el * 1e3, 3), bytes=b))
    for s in servers:
        s.close()
    return rows


class World:
    def __init__(self, lp):
        self.lp = lp
        self.silent, self.sport = lp.call(silent_server())
        self.servers = [self.silent]
        self.live = []
        for _ in range(4):
            r = Responder("ML-DSA-44", seq=1)
            s, p, _ = lp.call(net.run_node_folded(r, host=LOOP))
            r.endpoint = "%s:%d" % (LOOP, p)
            self.servers.append(s)
            self.live.append(r)

    def honest(self):
        r = Responder("ML-DSA-44", seq=1)
        s, p, _ = self.lp.call(net.run_node_folded(r, host=LOOP))
        r.endpoint = "%s:%d" % (LOOP, p)
        return r, s

    def close(self):
        for s in self.servers:
            s.close()


def wallclock(lp, world, beta, tau, w, delta, m_s, rep, maint=4, after=3,
              cfg=REVISED, max_periods=10):
    rng = random.Random(1000 * rep + 17 * m_s + int(100 * tau) + 7 * w + beta)
    resp, server = world.honest()
    key = int.from_bytes(resp.node_id, "big")
    self_id = rng.getrandbits(256)
    table = BucketTable(self_id, k=16, bucket_prefix_limit=None, table_prefix_limit=None)
    m = PromotionMachine(budget=beta, rng=rng, table=table, **dict(cfg, cand_ttl=1000))
    m.install(Entry(key, "%s:1" % LOOP, 1))
    for r in world.live:
        m.install(Entry(int.from_bytes(r.node_id, "big"), r.endpoint, r.seq))
    silent_ep = "%s:%d" % (LOOP, world.sport)
    for j in range(4):
        m.install(Entry(rng.getrandbits(256), silent_ep, 1))
    resp.seq = 2
    t_ok = {}

    def exchange(cand):
        host, _, p = cand.endpoint.rpartition(":")
        try:
            ok, _, _ = lp.call(net.promote_folded(b"\x02" * 32, cand.node_id.to_bytes(32, "big"),
                                                  cand.endpoint, cand.seq, host, int(p),
                                                  timeout=tau), timeout=tau + 10)
        except Exception:
            return False
        if ok and cand.node_id == key:
            t_ok.setdefault("t", time.perf_counter())
        return ok

    def check(entry):
        host, _, p = entry.endpoint.rpartition(":")
        try:
            live, _, _ = lp.call(net.check_liveness_folded(
                b"\x02" * 32, entry.node_id.to_bytes(32, "big"), entry.endpoint, host,
                int(p), timeout=tau), timeout=tau + 10)
        except Exception:
            return None
        if live is None:
            return None
        return Announcement(int.from_bytes(live[0], "big"), live[1], live[2])

    period_rows = []
    t_start = time.perf_counter()
    arrival = t_start + delta * rng.random()
    admitted_period = None
    next_start = t_start
    for period in range(max_periods):
        now = time.perf_counter()
        if now < next_start:
            time.sleep(next_start - now)
        p_start = time.perf_counter()
        m.begin_period()
        for s in range(m_s):
            for j in range(4):
                fake = key ^ (1 + s * 64 + j + 1000 * period)
                m.on_hint(fake, silent_ep, 5, "adv-%d" % s)
        if admitted_period is None and p_start >= arrival:
            m.on_hint(key, resp.endpoint, 2, "honest")
            admitted_period = period
        checks = m.run_period(exchange, check=check, concurrency=w, maint_budget=maint)
        m.expire()
        p_end = time.perf_counter()
        work = p_end - p_start
        period_rows.append(dict(beta=beta, tau=tau, w=w, delta=delta, m_s=m_s, rep=rep,
                                stmt_once=int(m.stmt_once), period=period,
                                work_s=round(work, 3), rounds=m.rounds_this_period,
                                exchange_s=round(m.exchange_time_this_period, 3),
                                sigma_s=round(work - m.exchange_time_this_period, 4),
                                checks=len(checks),
                                overrun=int(work > delta)))
        next_start = max(p_start + delta, p_end)
        if "t" in t_ok and period >= admitted_period + after:
            break
    server.close()
    cond = math.ceil(beta / w) * tau <= delta
    mbar = m_s + 1
    d_v = math.ceil(mbar / beta)
    delay = (t_ok["t"] - arrival) if "t" in t_ok else None
    summary = dict(beta=beta, tau=tau, w=w, delta=delta, m_s=m_s, rep=rep,
                   condition_holds=int(cond),
                   max_period_work_s=max(r["work_s"] for r in period_rows),
                   max_sigma_s=max(r["sigma_s"] for r in period_rows),
                   max_rounds=max(r["rounds"] for r in period_rows),
                   overrun_periods=sum(r["overrun"] for r in period_rows),
                   periods=len(period_rows),
                   checks=sum(r["checks"] for r in period_rows),
                   honest_delay_s=round(delay, 3) if delay is not None else "",
                   bound_s=round((d_v + 1) * delta, 3),
                   within_bound=int(delay is not None and delay <= (d_v + 1) * delta))
    return summary, period_rows


def shared_statement(lp, world, cfg, label, tau=TAU, classes=16, beta=16, w=16):
    m = PromotionMachine(budget=beta, **dict(cfg, cand_ttl=1000))
    nid = random.Random(5).getrandbits(256)
    m.install(Entry(nid, "%s:1" % LOOP, 1))
    for s in range(classes):
        m.on_hint(nid, "%s:%d" % (LOOP, world.sport), 2, "adv-%d" % s)

    def exchange(cand):
        host, _, p = cand.endpoint.rpartition(":")
        ok, _, _ = lp.call(net.promote_folded(b"\x02" * 32, cand.node_id.to_bytes(32, "big"),
                                              cand.endpoint, cand.seq, host, int(p),
                                              timeout=tau), timeout=tau + 10)
        return ok
    m.begin_period()
    t0 = time.perf_counter()
    m.run_promotions(exchange=exchange, concurrency=w)
    return dict(rule=label, classes=classes, beta=beta, w=w, tau=tau,
                attempts=m.stats.promotions_attempted, rounds=m.rounds_this_period,
                period_s=round(time.perf_counter() - t0, 3))


def write(rows, name):
    with open(os.path.join(RESULTS, name), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print("wrote results/%s" % name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=200)
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    todo = a.only.split(",") if a.only else ["costs", "wallclock"]
    if "costs" in todo:
        rows = delivery_and_admission()
        lp = Loop()
        trials = lp.call(promotions(a.trials), timeout=36000)
        lp.close()
        write(trials, "rev_event_costs_trials.csv")
        by = {}
        for r in trials:
            by.setdefault(r["variant"], []).append(r)
        for v, rs in by.items():
            xs = sorted(r["elapsed_ms"] for r in rs)
            kind = ("liveness check" if "liveness" in v else
                    "successful promotion" if v.startswith("ok") else "failed promotion")
            rows.append(dict(event=kind,
                             variant=v, median_us=round(1e3 * st.median(xs), 1),
                             bytes=rs[0]["bytes"],
                             note="p25 %.2f ms, p75 %.2f ms, ok %d/%d, %s" % (
                                 xs[len(xs) // 4], xs[3 * len(xs) // 4],
                                 sum(r["ok"] for r in rs), len(rs), rs[0]["detail"])))
        write(rows, "rev_event_costs.csv")
        for r in rows:
            print(r)
    if "wallclock" in todo:
        lp = Loop()
        world = World(lp)
        summaries, periods = [], []


        configs = ((16, TAU, 16, 2.0, a.reps), (16, 1.0, 16, 2.0, a.reps),
                   (16, 0.25, 4, 2.0, a.reps), (64, 0.25, 16, 2.0, a.reps),
                   (16, TAU, 4, 2.0, max(3, a.reps // 3)),
                   (16, 1.0, 1, 2.0, max(3, a.reps // 3)))
        for beta, tau, w, delta, reps in configs:
            for m_s in (4, 16):
                for rep in range(reps):
                    s, p = wallclock(lp, world, beta, tau, w, delta, m_s, rep)
                    summaries.append(s)
                    periods.extend(p)
                    print(s, flush=True)
        write(summaries, "rev_wallclock.csv")
        write(periods, "rev_wallclock_periods.csv")
        shared = []
        for rep in range(3):
            for cfg, label in ((REVISED, "once per period"), (ROUND_RULE, "once per round")):
                shared.append(dict(shared_statement(lp, world, cfg, label), rep=rep))
                print(shared[-1], flush=True)
        write(shared, "rev_wallclock_shared.csv")
        world.close()
        lp.close()


if __name__ == "__main__":
    main()
