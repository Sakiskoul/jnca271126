import argparse
import asyncio
import csv
import json
import os
import random
import socket
import statistics as st
import time

import hermes_net as net
import kem_auth
from hermes_session import Responder

CONFIGS = ("ML-DSA-44", "ML-DSA-65", "Falcon-512", "KEM")


async def serve(a):
    servers, card = [], []
    port = a.base_port
    for cfg in a.configs.split(","):
        for i in range(a.ids):
            endpoint = "%s:%d" % (a.announce_host, port)
            if cfg == "KEM":
                resp = kem_auth.KemResponder(endpoint=endpoint, seq=1)
                srv, p, _ = await kem_auth.run_responder(resp, host="0.0.0.0", port=port)
                resp.endpoint = endpoint
            else:
                resp = Responder(algorithm=cfg, endpoint=endpoint, seq=1)
                srv, p, _ = await net.run_responder_folded(resp, host="0.0.0.0", port=port)
            for s in srv.sockets:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            servers.append(srv)
            card.append(dict(config=cfg, index=i, port=p, id=resp.node_id.hex(),
                             endpoint=endpoint, seq=1))
            port += 1
    with open(a.card, "w") as f:
        json.dump(card, f, indent=1)
    print("serving %d responders, card in %s" % (len(card), a.card), flush=True)
    await asyncio.gather(*[s.serve_forever() for s in servers])


def connect_ms(addr, port, timeout=5.0):
    s = socket.socket()
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.connect((addr, port))
        return (time.perf_counter() - t0) * 1000.0
    except OSError:
        return None
    finally:
        s.close()


async def dial(a):
    card = json.load(open(a.card))
    addr = socket.gethostbyname(a.host)
    me = os.urandom(32)
    rng = random.Random(a.seed)
    rows = []
    for rnd in range(a.rounds):
        order = list(card)
        rng.shuffle(order)
        c = connect_ms(addr, order[0]["port"])
        rows.append(dict(path=a.label, round=rnd, config="tcp-connect", index="",
                         ok=int(c is not None), detail="", ms=round(c, 3) if c else "",
                         connect_ms="", reply_ms=""))
        for r in order:
            phases = {}
            node_id = bytes.fromhex(r["id"])
            if r["config"] == "KEM":
                ok, secs, detail = await kem_auth.promote(me, node_id, r["endpoint"], r["seq"],
                                                          addr, r["port"], timeout=10.0)
            else:
                ok, secs, detail = await net.promote_folded(me, node_id, r["endpoint"],
                                                            r["seq"], addr, r["port"],
                                                            timeout=10.0, phases=phases)
            rows.append(dict(path=a.label, round=rnd, config=r["config"], index=r["index"],
                             ok=int(bool(ok)), detail=detail, ms=round(secs * 1000.0, 3),
                             connect_ms=round(phases["connect"][0], 3) if phases.get("connect") else "",
                             reply_ms=round(phases["hello_to_proof"][0], 3)
                             if phases.get("hello_to_proof") else ""))
        if rnd % 5 == 4:
            print("round %d done" % (rnd + 1), flush=True)
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    for cfg in CONFIGS + ("tcp-connect",):
        v = [x["ms"] for x in rows if x["config"] == cfg and x["ok"] == 1]
        bad = sum(1 for x in rows if x["config"] == cfg and x["ok"] == 0)
        if v:
            print("%-12s n=%d median %.2f ms failures %d" % (cfg, len(v), st.median(v), bad))
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--announce-host", required=True)
    s.add_argument("--ids", type=int, default=4)
    s.add_argument("--base-port", type=int, default=40500)
    s.add_argument("--configs", default=",".join(CONFIGS))
    s.add_argument("--card", default="card_rev.json")
    d = sub.add_parser("dial")
    d.add_argument("--host", required=True)
    d.add_argument("--card", required=True)
    d.add_argument("--rounds", type=int, default=25)
    d.add_argument("--label", required=True)
    d.add_argument("--out", required=True)
    d.add_argument("--seed", type=int, default=20261124)
    a = ap.parse_args()
    if a.cmd == "serve":
        asyncio.run(serve(a))
    else:
        return asyncio.run(dial(a))


if __name__ == "__main__":
    main()
