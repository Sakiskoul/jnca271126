import argparse
import asyncio
import csv
import ctypes
import os
import random
import socket
import statistics as st
import struct
import sys
import time

import enr
import hermes_net as net
import rlp_codec as rlp
from hermes_session import Responder
from hermes_state import REVISED, Announcement, BucketTable, Entry, PromotionMachine

STREAMS = ("path", "bg", "chk")
OUTCOMES = ("ok", "refused", "timeout", "unreachable")
INSTALLS = ("inserted", "updated", "replacement", "refused_prefix", "stale")
INSTALL_STATS = dict(inserted="table_inserted", updated="table_updated",
                     replacement="table_replacement",
                     refused_prefix="table_refused_prefix", stale="table_stale")
INSTALL_RESULT = {"inserted": "inserted", "inserted-evicting": "inserted",
                  "updated": "updated", "replacement": "replacement",
                  "refused-prefix": "refused_prefix", "stale": "stale"}


def outcome_of(detail):
    if detail in ("verified", "live"):
        return "ok"
    if detail == "timeout":
        return "timeout"
    if detail.startswith("transport") or detail.startswith("dropped"):
        return "unreachable"
    return "refused"
from nodes_message import body as nodes_body

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results")
LOOP = "127.0.0.1"
PACKET_FRAMING = 87
FINDNODE, NODES = 0x03, 0x04
K, ALPHA = 16, 3


TIMEOUT = 1.5
MAINT = 4
FAIL_DETAIL = {}

BASELINE_CFG = dict(REVISED, cand_slots=None, quota_per_source=10 ** 9,
                    reserve_frac=0.0, schedule="fifo")


def endpoint_str(udp, tcp):
    return "%s:%d:%d" % (LOOP, udp, tcp)


def set_host(host):
    global LOOP
    LOOP = host


SIO_UDP_CONNRESET = 0x9800000C


def udp_socket():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((LOOP, 0))
    if sys.platform == "win32":
        from ctypes import wintypes
        ws2 = ctypes.windll.ws2_32
        ws2.WSAIoctl.argtypes = [ctypes.c_size_t, wintypes.DWORD, ctypes.c_void_p,
                                 wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                 ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
                                 ctypes.c_void_p]
        flag, ret = wintypes.BOOL(False), wintypes.DWORD(0)
        if ws2.WSAIoctl(s.fileno(), SIO_UDP_CONNRESET, ctypes.byref(flag),
                        ctypes.sizeof(flag), None, 0, ctypes.byref(ret), None, None) != 0:
            raise OSError("SIO_UDP_CONNRESET failed")
    s.setblocking(False)
    return s


def parse_endpoint(ep):
    ip, udp, tcp = ep.rsplit(":", 2)
    return ip, int(udp), int(tcp)


def record_bytes(node_id, endpoint, seq):
    ip, udp, tcp = parse_endpoint(endpoint)
    pairs = enr.base_pairs(ip, udp, tcp, b"hpq")
    pairs[b"nid"] = node_id.to_bytes(32, "big")
    return enr.Record(seq, pairs, b"").encode()


def parse_record(blob):
    r = enr.Record.decode(blob)
    ip = ".".join(str(b) for b in r.pairs[b"ip"])
    udp = rlp.from_bytes_be(r.pairs[b"udp"])
    tcp = rlp.from_bytes_be(r.pairs[b"tcp"])
    return int.from_bytes(r.pairs[b"nid"], "big"), endpoint_str(udp, tcp), r.seq


def decode_nodes(data):
    items = rlp.decode(data[1:])
    return [rlp.encode(x) for x in items[2]]

class Proto(asyncio.DatagramProtocol):
    def __init__(self, node):
        self.node = node

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.node.on_datagram(data, addr)

    def error_received(self, exc):
        pass


class TNode:
    def __init__(self, idx, mode, beta, width=None, maint=MAINT):
        self.idx = idx
        self.mode = mode
        self.responder = Responder("ML-DSA-44", seq=1)
        self.key = int.from_bytes(self.responder.node_id, "big")
        cfg = BASELINE_CFG if mode == "baseline" else REVISED
        self.table = BucketTable(self.key, k=K, n_buckets=17, bucket_prefix_limit=None,
                                 table_prefix_limit=None)
        self.machine = PromotionMachine(budget=beta, table=self.table,
                                        **dict(cfg, global_cands=512))
        self.width = width or beta
        self.maint = 0 if mode == "inline" else maint
        self.pending = {}
        self.reqid = 0
        self.bytes_udp = 0
        self.bytes_tcp = 0
        self.promote_ok = 0
        self.promote_fail = 0
        self.checks_ok = 0
        self.checks_fail = 0

        self.work = {st_: dict({o: 0 for o in OUTCOMES}, attempts=0, bytes=0)
                     for st_ in STREAMS}
        self.work["chk"]["superseded"] = 0
        self.installs = {st_: {i: 0 for i in INSTALLS} for st_ in ("path", "bg")}
        self.queries = 0
        self.unanswered = 0
        self.servers = []
        self.records_received = 0
        self.seen_ids = set()
        self.auth_ids = set()

    async def start(self, loop):
        self.transport, _ = await loop.create_datagram_endpoint(
            lambda: Proto(self), sock=udp_socket())
        self.udp = self.transport.get_extra_info("sockname")[1]

        server, tcp, _ = await net.run_node_folded(self.responder, host=LOOP)
        self.servers.append(server)
        self.tcp = tcp
        self.responder.endpoint = endpoint_str(self.udp, self.tcp)

    async def rehome(self, loop):
        for s in self.servers:
            s.close()
        self.transport.close()
        await self.start(loop)
        self.responder.seq += 1

    def announce(self):
        return (self.key, self.responder.endpoint, self.responder.seq)


    def on_datagram(self, data, addr):
        if data[0] == FINDNODE:
            reqid, target = data[1:9], int.from_bytes(data[9:41], "big")


            if len(data) > 41:
                try:
                    self.admit(parse_record(data[41:]), "in-%d" % addr[1])
                except Exception:
                    pass
            entries = sorted(self.machine.entries.values(),
                             key=lambda e: e.node_id ^ target)[:K]
            blobs = [record_bytes(e.node_id, e.endpoint, e.seq) for e in entries]

            out, chunk = [], []
            for b in blobs:
                if len(nodes_body(chunk + [b], request_id=reqid)) > 1193:
                    out.append(chunk)
                    chunk = []
                chunk.append(b)
            out.append(chunk)
            for c in out:
                msg = nodes_body(c, total=len(out), request_id=reqid)
                self.transport.sendto(msg, addr)
        elif data[0] == NODES:
            items = rlp.decode(data[1:])
            reqid = items[0]
            fut = self.pending.get(reqid)
            if fut is not None and not fut.done():
                self.bytes_udp += len(data) + PACKET_FRAMING
                fut.set_result([rlp.encode(x) for x in items[2]])

    async def query(self, endpoint, target):
        _, udp, _ = parse_endpoint(endpoint)
        self.reqid += 1
        reqid = struct.pack(">Q", self.reqid)
        fut = asyncio.get_event_loop().create_future()
        self.pending[reqid] = fut
        msg = bytes([FINDNODE]) + reqid + target.to_bytes(32, "big") +             record_bytes(self.key, self.responder.endpoint, self.responder.seq)
        self.bytes_udp += len(msg) + PACKET_FRAMING
        self.queries += 1
        self.transport.sendto(msg, (LOOP, udp))
        try:
            blobs = await asyncio.wait_for(fut, 0.7)
        except asyncio.TimeoutError:
            self.unanswered += 1
            return None
        finally:
            self.pending.pop(reqid, None)
        self.records_received += len(blobs)
        return [parse_record(b) for b in blobs]


    async def exchange(self, cand):
        return await self.exchange_stmt(cand.node_id, cand.endpoint, cand.seq, "bg")

    async def exchange_stmt(self, node_id, endpoint, seq, stream="path"):
        ip, udp, tcp = parse_endpoint(endpoint)
        meter = {}
        ok, _, detail = await net.promote_folded(self.responder.node_id,
                                                 node_id.to_bytes(32, "big"),
                                                 endpoint, seq, ip, tcp,
                                                 timeout=TIMEOUT, meter=meter)
        nbytes = meter.get("sent", 0) + meter.get("recv", 0)
        self.bytes_tcp += nbytes
        w = self.work[stream]
        w["attempts"] += 1
        w["bytes"] += nbytes
        w[outcome_of(detail)] += 1
        if ok:
            self.promote_ok += 1
            self.auth_ids.add(node_id)
        else:
            self.promote_fail += 1
            FAIL_DETAIL[detail] = FAIL_DETAIL.get(detail, 0) + 1
        return ok

    async def check(self, snap):
        ip, udp, tcp = parse_endpoint(snap.endpoint)
        meter = {}
        live, _, detail = await net.check_liveness_folded(
            self.responder.node_id, snap.node_id.to_bytes(32, "big"),
            snap.endpoint, ip, tcp, timeout=TIMEOUT, meter=meter)
        nbytes = meter.get("sent", 0) + meter.get("recv", 0)
        self.bytes_tcp += nbytes
        w = self.work["chk"]
        w["attempts"] += 1
        w["bytes"] += nbytes
        w[outcome_of(detail)] += 1
        if live is None:
            self.checks_fail += 1
            FAIL_DETAIL["check " + detail] = FAIL_DETAIL.get("check " + detail, 0) + 1
            return None
        self.checks_ok += 1
        nid, ep, seq = live
        return Announcement(int.from_bytes(nid, "big"), ep, seq)

    def _install_counts(self):
        st_ = self.machine.stats
        return {k: getattr(st_, v) for k, v in INSTALL_STATS.items()}
    async def period(self):
        m = self.machine
        m.begin_period()
        chosen = []
        if self.maint:
            chosen = [(i, BucketTable.snapshot(m.entries[i]))
                      for i in m.table.next_checks(m, self.maint) if i in m.entries]
        checks = [asyncio.ensure_future(self.check(s)) for _, s in chosen]
        picker = m.make_picker()
        before = self._install_counts()
        for _ in range(m.max_rounds(self.width)):
            batch = m.form_round(picker, self.width)
            if not batch:
                break
            results = await asyncio.gather(*[self.exchange(c) for c in batch])
            m.finish_round(batch, results)
        after = self._install_counts()
        for k in INSTALLS:
            self.installs["bg"][k] += after[k] - before[k]
        answers = await asyncio.gather(*checks)
        for (i, snap), a in zip(chosen, answers):
            if m.table.on_check(m, i, a, snapshot=snap) == "superseded":
                self.work["chk"]["superseded"] += 1
        m.expire()

    def admit(self, hint, source):
        node_id, ep, seq = hint
        if node_id == self.key:
            return
        self.seen_ids.add(node_id)
        if self.mode == "inline":
            e = self.machine.entries.get(node_id)
            if e is None or seq > e.seq:
                self.table.install(self.machine, Entry(node_id, ep, seq))
            return
        self.machine.on_hint(node_id, ep, seq, source)

    async def lookup(self, target, network_keys):
        m = self.machine
        start = time.perf_counter()
        q0, u0, b0 = self.queries, self.unanswered, (self.bytes_udp, self.bytes_tcp)
        path0 = dict(self.work["path"])
        auth = {e.node_id: (e.endpoint, e.seq) for e in m.entries.values()}
        initial = set(auth)
        hints = {}
        failed = set()
        asked, answered = set(), set()
        on_path = 0
        rounds = 0
        while True:
            pool = dict(auth)
            if self.mode != "table":
                for i, (ep, seq) in hints.items():
                    have = auth.get(i)
                    if (have is None or seq > have[1]) and (i, ep, seq) not in failed:
                        pool[i] = (ep, seq)
            closest = sorted(pool, key=lambda i: i ^ target)[:K]
            todo = [i for i in closest if i not in asked][:ALPHA]
            if not todo:
                break
            if self.mode in ("hermes", "baseline"):
                need = [i for i in todo if auth.get(i) != pool[i]]
                if need:
                    oks = await asyncio.gather(*[self.exchange_stmt(i, *pool[i])
                                                 for i in need])
                    on_path += len(need)
                    for i, ok in zip(need, oks):
                        if ok:
                            auth[i] = pool[i]
                            outcome = m.install_verified(i, *pool[i])
                            self.installs["path"][INSTALL_RESULT[outcome]] += 1
                        else:
                            failed.add((i,) + pool[i])
                    continue
            rounds += 1
            replies = await asyncio.gather(*[self.query(pool[i][0], target) for i in todo])
            for i, hs in zip(todo, replies):
                asked.add(i)
                if hs is None:
                    continue
                answered.add(i)
                for h in hs:
                    nid, ep, seq = h
                    if nid == self.key:
                        continue
                    self.admit(h, "src-%d" % (i % 1000003))
                    have = hints.get(nid)
                    if have is None or seq > have[1]:
                        hints[nid] = (ep, seq)
                    if self.mode == "inline":
                        cur = auth.get(nid)
                        if cur is None or seq > cur[1]:
                            auth[nid] = (ep, seq)
        result = sorted(answered, key=lambda i: i ^ target)[:K]
        truth = sorted((x for x in network_keys if x != self.key),
                       key=lambda x: x ^ target)[:K]
        reused = len(asked & initial)
        path = self.work["path"]
        return dict(rounds=rounds, asked=len(asked), on_path_promotions=on_path,
                    overlap=len(set(result) & set(truth)) / K,
                    closest_found=int(truth[0] in result),
                    reused=reused, lookup_ms=(time.perf_counter() - start) * 1000.0,
                    completed=1, answered=len(answered),
                    queries=self.queries - q0, unanswered=self.unanswered - u0,
                    udp=self.bytes_udp - b0[0], tcp=self.bytes_tcp - b0[1],
                    **{"path_" + o: path[o] - path0[o] for o in OUTCOMES})


async def bounded(coros, width):
    sem = asyncio.Semaphore(width)
    async def one(c):
        async with sem:
            return await c
    return await asyncio.gather(*[one(c) for c in coros])


async def run(mode, scenario, n, beta, lookups, seed, out_rows):
    rng = random.Random(seed)
    loop = asyncio.get_event_loop()
    nodes = [TNode(i, mode, beta) for i in range(n)]
    for x in nodes:
        await x.start(loop)
    boots = nodes[:4]
    for x in nodes:
        for b in boots:
            if b is not x:
                x.machine.install(Entry(b.key, b.responder.endpoint, b.responder.seq))
    keys = [x.key for x in nodes]

    for p in range(8):
        await bounded([x.lookup(rng.getrandbits(256), keys) for x in nodes[1:]], 16)
        await bounded([x.period() for x in nodes], 4)

    j = TNode(n, mode, beta)
    await j.start(loop)
    for b in boots:
        j.machine.install(Entry(b.key, b.responder.endpoint, b.responder.seq))
    keys.append(j.key)
    attacker = []
    if scenario == "flood":
        refusing = Responder("ML-DSA-44", seq=1)
        srv, port, _ = await net.run_responder_folded(refusing, host=LOOP)
        attacker.append(srv)
    t0 = time.perf_counter()
    for step in range(lookups):
        lk_start = time.perf_counter() - t0
        if scenario == "rehome" and step == lookups // 3:
            for x in nodes[4:12]:
                await x.rehome(loop)
        if scenario == "flood":
            for s in range(8):
                for q in range(16):
                    j.admit((rng.getrandbits(256), endpoint_str(1, port), 1), "adv-%d" % s)
        res = await j.lookup(rng.getrandbits(256), keys)
        table_after_lookup = len(j.machine.entries)


        others = rng.sample(nodes[1:], 8)
        if scenario == "rehome" and step >= lookups // 3:
            others = list({id(x): x for x in others + nodes[4:12]}.values())
        await asyncio.gather(*[x.lookup(x.key if x in nodes[4:12] else rng.getrandbits(256), keys)
                               for x in others])
        await bounded([x.period() for x in nodes + [j]], 4)
        stale = 0
        if scenario == "rehome":
            moved = {x.key: x.responder.endpoint for x in nodes[4:12]}
            stale = sum(1 for k2, ep in moved.items()
                        if k2 in j.machine.entries and j.machine.entries[k2].endpoint != ep)
        row = dict(mode=mode, scenario=scenario, seed=seed, step=step,
                   elapsed_s=round(time.perf_counter() - t0, 3),
                   lk_start_s=round(lk_start, 3), lk_completed=res["completed"],
                   lk_answered=res["answered"], lk_queries=res["queries"],
                   lk_unanswered=res["unanswered"], lk_udp_bytes=res["udp"],
                   lk_tcp_bytes=res["tcp"],
                   **{"lk_path_" + o: res["path_" + o] for o in OUTCOMES},
                   table_after_lookup=table_after_lookup,
                   table=len(j.machine.entries), rounds=res["rounds"],
                   asked=res["asked"], overlap=round(res["overlap"], 4),
                   closest_found=res["closest_found"],
                   on_path_promotions=res["on_path_promotions"],
                   reused=res["reused"], lookup_ms=round(res["lookup_ms"], 1),
                   seen_ids=len(j.seen_ids), auth_ids=len(j.auth_ids),
                   records_received=j.records_received,
                   udp_bytes=j.bytes_udp, tcp_bytes=j.bytes_tcp,
                   promotions_ok=j.promote_ok, promotions_failed=j.promote_fail,
                   candidates=j.machine.total_cands(), stale_moved=stale,
                   checks_ok=j.checks_ok, checks_failed=j.checks_fail,
                   evicted=j.machine.stats.evicted_after_liveness,
                   replacements_installed=j.machine.stats.replacements_installed,
                   refused_not_newer=j.machine.stats.table_stale,
                   max_rounds=j.machine.stats.max_rounds_in_period)
        for st_ in STREAMS:
            for k, v in j.work[st_].items():
                row["%s_%s" % (st_, k)] = v
        for st_ in ("path", "bg"):
            for k, v in j.installs[st_].items():
                row["inst_%s_%s" % (st_, k)] = v
        out_rows.append(row)
    for x in nodes + [j]:
        for s in x.servers:
            s.close()
        x.transport.close()
    for s in attacker:
        s.close()
    await asyncio.sleep(0.2)


def pctl(values, q):
    v = sorted(values)
    return v[max(0, -(-int(round(q * 100)) * len(v) // 100) - 1)]


SEED_KEYS = None

def per_seed(rows, lookups):
    out = []
    groups = {}
    for r in rows:
        groups.setdefault((r["mode"], r["scenario"], r["seed"]), []).append(r)
    for (mode, scenario, seed), rs in groups.items():
        rs = sorted(rs, key=lambda r: int(r["step"]))
        last = rs[-1]
        f = lambda rr, k: [float(r[k]) for r in rr]
        first8 = [r for r in rs if int(r["step"]) < 8]
        later = [r for r in rs if int(r["step"]) >= 8]
        d = dict(mode=mode, scenario=scenario, seed=seed,
                 scheduled=lookups, recorded=len(rs),
                 completed=int(sum(f(rs, "lk_completed"))))
        d["unfinished"] = lookups - d["completed"]
        d.update(dur_median_ms=round(st.median(f(rs, "lookup_ms")), 1),
                 dur_p95_ms=round(pctl(f(rs, "lookup_ms"), 0.95), 1),
                 dur_max_ms=round(max(f(rs, "lookup_ms")), 1),
                 dur_median_first8_ms=round(st.median(f(first8, "lookup_ms")), 1),
                 dur_median_later_ms=round(st.median(f(later, "lookup_ms")), 1),
                 dur_p95_later_ms=round(pctl(f(later, "lookup_ms"), 0.95), 1),
                 overlap_first8=round(st.mean(f(first8, "overlap")), 4),
                 overlap_later=round(st.mean(f(later, "overlap")), 4),
                 overlap_final=float(last["overlap"]),
                 overlap_min=min(f(rs, "overlap")),
                 queries=int(sum(f(rs, "lk_queries"))),
                 unanswered=int(sum(f(rs, "lk_unanswered"))),
                 asked=int(sum(f(rs, "asked"))),
                 path_per_asked=round(sum(f(rs, "lk_path_ok") + f(rs, "lk_path_refused")
                                          + f(rs, "lk_path_timeout")
                                          + f(rs, "lk_path_unreachable"))
                                      / max(1.0, sum(f(rs, "asked"))), 3),
                 path_max_lookup=int(max(f(rs, "on_path_promotions"))),
                 table_final=int(last["table"]),
                 table_after_first=int(rs[0]["table_after_lookup"]))
        for k in last:
            if k.split("_")[0] in STREAMS or k.startswith("inst_") or k in (
                    "udp_bytes", "tcp_bytes", "promotions_ok", "promotions_failed",
                    "checks_ok", "checks_failed", "evicted", "replacements_installed",
                    "refused_not_newer", "max_rounds", "seen_ids", "auth_ids",
                    "records_received", "stale_moved"):
                d[k] = last[k]
        out.append(d)
    return out


def summarize_seeds(seed_rows):
    out = []
    groups = {}
    for r in seed_rows:
        groups.setdefault((r["mode"], r["scenario"]), []).append(r)
    for (mode, scenario), rs in groups.items():
        d = dict(mode=mode, scenario=scenario, runs=len(rs))
        for k in rs[0]:
            if k in ("mode", "scenario", "seed"):
                continue
            vals = [float(r[k]) for r in rs]
            d[k] = round(st.mean(vals), 3)
            d[k + "_min"] = min(vals)
            d[k + "_max"] = max(vals)
        out.append(d)
    return out


def summarize(rows, lookups):
    summary = []
    groups = {}
    for r in rows:
        groups.setdefault((r["mode"], r["scenario"]), []).append(r)
    for (mode, scenario), rs in groups.items():
        last = [r for r in rs if int(r["step"]) == lookups - 1]
        first8 = [r for r in rs if int(r["step"]) < 8]
        later = [r for r in rs if int(r["step"]) >= 8]
        f = lambda rr, k: [float(r[k]) for r in rr]
        summary.append(dict(mode=mode, scenario=scenario, runs=len(last),
                            overlap_first8=round(st.mean(f(first8, "overlap")), 3),
                            overlap_later=round(st.mean(f(later, "overlap")), 3),
                            overlap_final=round(st.mean(f(last, "overlap")), 3),
                            lookup_ms_median=round(st.median(f(rs, "lookup_ms")), 1),
                            rounds_mean=round(st.mean(f(rs, "rounds")), 2),
                            on_path_per_lookup=round(st.mean(f(rs, "on_path_promotions")), 2),
                            on_path_per_lookup_later=round(st.mean(f(later, "on_path_promotions")), 2),
                            reused_frac_later=round(sum(f(later, "reused")) /
                                                    max(1, sum(f(later, "asked"))), 3),
                            seen_ids=round(st.mean(f(last, "seen_ids")), 1),
                            auth_ids=round(st.mean(f(last, "auth_ids")), 1),
                            records_received=round(st.mean(f(last, "records_received")), 1),
                            closest_found_final=round(st.mean(f(last, "closest_found")), 3),
                            table_final=round(st.mean(f(last, "table")), 1),
                            udp_kib=round(st.mean(f(last, "udp_bytes")) / 1024, 1),
                            tcp_kib=round(st.mean(f(last, "tcp_bytes")) / 1024, 1),
                            promotions_ok=round(st.mean(f(last, "promotions_ok")), 1),
                            promotions_failed=round(st.mean(f(last, "promotions_failed")), 1),
                            stale_moved_final=round(st.mean(f(last, "stale_moved")), 2),
                            checks_ok=round(st.mean(f(last, "checks_ok")), 1),
                            checks_failed=round(st.mean(f(last, "checks_failed")), 1),
                            evicted=round(st.mean(f(last, "evicted")), 2),
                            refused_not_newer=round(st.mean(f(last, "refused_not_newer")), 2),
                            max_rounds=max(f(rs, "max_rounds"))))
    return summary


def write_csv(name, rows):
    with open(os.path.join(RESULTS, name), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=32)
    ap.add_argument("--beta", type=int, default=8)
    ap.add_argument("--lookups", type=int, default=24)
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--modes", default="hermes,table,baseline,inline")
    ap.add_argument("--scenarios", default="join,rehome,flood")
    ap.add_argument("--tag", default="",
                    help="write testbed_<tag>.csv only, for runs split over processes")
    ap.add_argument("--merge", default="",
                    help="comma-separated tags to merge into testbed.csv and the summary")
    ap.add_argument("--host", default=LOOP,
                    help="loopback address of every node of this process. Processes "
                         "that run at the same time need distinct addresses, or a port "
                         "released by one network can be bound by a node of another, "
                         "and a stale endpoint of one network then reaches the other")
    a = ap.parse_args()
    set_host(a.host)
    if a.merge:
        rows = []
        for tag in a.merge.split(","):
            with open(os.path.join(RESULTS, "testbed_%s.csv" % tag)) as f:
                rows.extend(csv.DictReader(f))
        write_csv("testbed.csv", rows)
        seeds = per_seed(rows, a.lookups)
        write_csv("testbed_seeds.csv", seeds)
        summary = summarize_seeds(seeds)
        write_csv("testbed_summary.csv", summary)
        for s in seeds:
            print(s["mode"], s["scenario"], s["seed"], s["completed"], s["dur_median_ms"],
                  s["dur_p95_ms"], s["overlap_later"], s["table_final"])
        return
    rows = []
    for scenario in a.scenarios.split(","):
        for mode in a.modes.split(","):
            for seed in range(a.seeds):
                asyncio.run(run(mode, scenario, a.n, a.beta, a.lookups, 100 + seed, rows))
                last = [r for r in rows if r["mode"] == mode and r["scenario"] == scenario
                        and r["seed"] == 100 + seed][-1]
                print(mode, scenario, seed, {k: last[k] for k in ("table", "overlap",
                      "closest_found", "udp_bytes", "tcp_bytes", "promotions_ok",
                      "promotions_failed", "stale_moved")}, flush=True)
    if a.tag:
        write_csv("testbed_%s.csv" % a.tag, rows)
        return
    write_csv("testbed.csv", rows)
    seeds = per_seed(rows, a.lookups)
    write_csv("testbed_seeds.csv", seeds)
    write_csv("testbed_summary.csv", summarize_seeds(seeds))


if __name__ == "__main__":
    main()
