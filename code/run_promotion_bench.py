import asyncio
import csv
import os
import statistics as st
import sys
import time

from hermes_net import (IDEAL, Link, handshake_bytes,
                        handshake_bytes_folded, promote,
                        promote_folded, run_responder,
                        run_responder_folded)
from hermes_session import Responder

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")


DELAYS_MS = (0.0, 10.0, 25.0, 50.0)
LOSSES = (0.0, 0.02, 0.10)
CONCURRENCY = (1, 4, 16, 64)


async def sequential(responder, port, me, trials, link, dial=promote):
    times, ok = [], 0
    for _ in range(trials):
        good, secs, _ = await dial(me, responder.node_id,
                                   responder.endpoint, responder.seq,
                                   "127.0.0.1", port, link, timeout=5.0)
        if good:
            ok += 1
            times.append(secs * 1000.0)
    return times, ok
async def concurrent(responder, port, me, n, link):
    started = time.perf_counter()
    results = await asyncio.gather(*[
        promote(me, responder.node_id, responder.endpoint, responder.seq,
                "127.0.0.1", port, link, timeout=10.0) for _ in range(n)])
    wall = time.perf_counter() - started
    good = [r for r in results if r[0]]
    per = [r[1] * 1000.0 for r in good]
    return wall * 1000.0, len(good), per


async def main():
    trials = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    os.makedirs(RESULTS, exist_ok=True)
    me = os.urandom(32)
    rows = []

    for algorithm in ("ML-DSA-44", "Falcon-512"):
        responder = Responder(algorithm=algorithm,
                              endpoint="203.0.113.7:30303", seq=7)


        server, port, _ = await run_responder_folded(responder, link=IDEAL)
        try:
            times, ok = await sequential(responder, port, me, trials, IDEAL,
                                         dial=promote_folded)
        finally:
            server.close()
            await server.wait_closed()
        if times:
            times.sort()
            rows.append({
                "algorithm": algorithm, "case": "folded",
                "one_way_delay_ms": 0.0, "loss": 0.0, "concurrency": 1,
                "trials": trials, "completed": ok,
                "median_ms": round(st.median(times), 2),
                "p95_ms": round(times[min(len(times) - 1,
                                          int(0.95 * len(times)))], 2),
                "wall_ms": "",
            })
            print("  %-11s folded, no delay  median %7.2f ms"
                  % (algorithm, st.median(times)))


        for delay in DELAYS_MS:
            link = Link(delay_ms=delay)
            server, port, _ = await run_responder(responder, link=link)
            try:
                times, ok = await sequential(responder, port, me, trials, link)
            finally:
                server.close()
                await server.wait_closed()
            if not times:
                continue
            times.sort()
            rows.append({
                "algorithm": algorithm, "case": "sequential",
                "one_way_delay_ms": delay, "loss": 0.0, "concurrency": 1,
                "trials": trials, "completed": ok,
                "median_ms": round(st.median(times), 2),
                "p95_ms": round(times[min(len(times) - 1,
                                          int(0.95 * len(times)))], 2),
                "wall_ms": "",
            })
            print("  %-11s delay %4.0f ms  median %7.2f ms  p95 %7.2f ms"
                  % (algorithm, delay, st.median(times), times[-1]))


        for loss in LOSSES[1:]:
            link = Link(delay_ms=10.0, loss=loss)
            server, port, _ = await run_responder(responder, link=link)
            try:
                times, ok = await sequential(responder, port, me, trials, link)
            finally:
                server.close()
                await server.wait_closed()
            rows.append({
                "algorithm": algorithm, "case": "loss",
                "one_way_delay_ms": 10.0, "loss": loss, "concurrency": 1,
                "trials": trials, "completed": ok,
                "median_ms": round(st.median(times), 2) if times else "",
                "p95_ms": "", "wall_ms": "",
            })
            print("  %-11s loss %4.0f%%     completed %d of %d"
                  % (algorithm, loss * 100, ok, trials))


        for n in CONCURRENCY:
            link = Link(delay_ms=10.0)
            server, port, _ = await run_responder(responder, link=link)
            try:
                wall, ok, per = await concurrent(responder, port, me, n, link)
            finally:
                server.close()
                await server.wait_closed()
            rows.append({
                "algorithm": algorithm, "case": "concurrent",
                "one_way_delay_ms": 10.0, "loss": 0.0, "concurrency": n,
                "trials": n, "completed": ok,
                "median_ms": round(st.median(per), 2) if per else "",
                "p95_ms": "", "wall_ms": round(wall, 2),
            })
            print("  %-11s %3d at once   %d completed, wall %7.2f ms, "
                  "median each %6.2f ms"
                  % (algorithm, n, ok, wall, st.median(per) if per else 0))

    path = os.path.join(RESULTS, "promotion_latency.csv")
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


    wire = []
    for algorithm in ("ML-DSA-44", "Falcon-512"):
        r = Responder(algorithm=algorithm, endpoint="203.0.113.7:30303")
        for form, fn in (("folded", handshake_bytes_folded),
                         ("two", handshake_bytes)):
            b = dict(fn(r))
            b["algorithm"] = algorithm
            b["form"] = form
            wire.append(b)
            print("  %-11s %-6s wire: initiator %d B, responder %d B, "
                  "total %d B" % (algorithm, form, b["initiator_total"],
                                  b["responder_total"], b["total"]))
    fields = []
    for row in wire:
        for key in row:
            if key not in fields:
                fields.append(key)
    for row in wire:
        for key in fields:
            row.setdefault(key, "")
    path2 = os.path.join(RESULTS, "promotion_wire.csv")
    with open(path2, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(wire)

    print("\nwritten to results/promotion_latency.csv and promotion_wire.csv")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.get_event_loop().run_until_complete(main()))
