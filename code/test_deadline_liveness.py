import asyncio
import os
import socket
import time

import oqs

import hermes_net as net
import kem_auth
from hermes_session import (CHALLENGE_BYTES, KEM, Responder, channel_binding,
                            encode_hint, frame, pack_fields, transcript,
                            transcript_live, verify_liveness, verify_promotion,
                            sha3_256)

LOOP = "127.0.0.1"
TAU = 0.5
SLACK = 0.25


def closed_port():
    s = socket.socket()
    s.bind((LOOP, 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def silent_server():
    held = []

    async def handle(r, w):
        held.append(w)
        await asyncio.sleep(30)
    server = await asyncio.start_server(handle, LOOP, 0)
    return server, server.sockets[0].getsockname()[1]


async def drip_server(step):
    async def handle(r, w):
        try:
            await r.read(1 << 16)
            w.write(b"\x00\x00\x10\x00")
            await w.drain()
            for _ in range(200):
                await asyncio.sleep(step)
                w.write(b"\x12")
                await w.drain()
        except Exception:
            pass
    server = await asyncio.start_server(handle, LOOP, 0)
    return server, server.sockets[0].getsockname()[1]

def case(fn):
    CASES.append(fn)
    return fn


CASES = []


@case
async def deadline_closed_port():
    port = closed_port()
    resp = Responder("ML-DSA-44", seq=1)
    t0 = time.perf_counter()
    ok, el, detail = await net.promote_folded(b"\x01" * 32, resp.node_id,
                                              "%s:%d" % (LOOP, port), 1, LOOP,
                                              port, timeout=TAU)
    wall = time.perf_counter() - t0
    assert not ok and wall < TAU + SLACK, (wall, detail)
    return "refused port ends after %.3f s (%s)" % (wall, detail)


@case
async def deadline_silent_endpoint():
    server, port = await silent_server()
    resp = Responder("ML-DSA-44", seq=1)
    out = []
    for fn in ("folded", "two-message", "kem"):
        t0 = time.perf_counter()
        if fn == "folded":
            ok, _, d = await net.promote_folded(b"\x01" * 32, resp.node_id, "x", 1,
                                                LOOP, port, timeout=TAU)
        elif fn == "two-message":
            ok, _, d = await net.promote(b"\x01" * 32, resp.node_id, "x", 1,
                                         LOOP, port, timeout=TAU)
        else:
            ok, _, d = await kem_auth.promote(b"\x01" * 32, resp.node_id, "x", 1,
                                              LOOP, port, timeout=TAU)
        wall = time.perf_counter() - t0
        assert not ok and d == "timeout" and wall < TAU + SLACK, (fn, wall, d)
        out.append("%s %.3f s" % (fn, wall))
    server.close()
    return ", ".join(out)


@case
async def deadline_drip_responder():
    server, port = await drip_server(TAU / 4)
    resp = Responder("ML-DSA-44", seq=1)
    t0 = time.perf_counter()
    ok, _, d = await net.promote_folded(b"\x01" * 32, resp.node_id, "x", 1,
                                        LOOP, port, timeout=TAU)
    wall = time.perf_counter() - t0
    t1 = time.perf_counter()
    live, _, d2 = await net.check_liveness_folded(b"\x01" * 32, resp.node_id,
                                                  "x", LOOP, port, timeout=TAU)
    wall2 = time.perf_counter() - t1
    server.close()
    assert not ok and d == "timeout" and wall < TAU + SLACK, (wall, d)
    assert live is None and d2 == "timeout" and wall2 < TAU + SLACK, (wall2, d2)
    return "promotion %.3f s, check %.3f s" % (wall, wall2)


@case
async def liveness_live_holder():
    resp = Responder("ML-DSA-44", seq=7)
    server, port, outcomes = await net.run_node_folded(resp, host=LOOP)
    resp.endpoint = "%s:%d" % (LOOP, port)
    live, el, d = await net.check_liveness_folded(b"\x02" * 32, resp.node_id,
                                                  resp.endpoint, LOOP, port,
                                                  timeout=2.0)
    assert live == (resp.node_id, resp.endpoint, 7), (live, d)

    ok, _, d2 = await net.promote_folded(b"\x02" * 32, resp.node_id,
                                         resp.endpoint, 7, LOOP, port, timeout=2.0)
    assert ok, d2

    resp.seq = 9
    live2, _, _ = await net.check_liveness_folded(b"\x02" * 32, resp.node_id,
                                                  resp.endpoint, LOOP, port,
                                                  timeout=2.0)
    server.close()
    assert live2 == (resp.node_id, resp.endpoint, 9)
    return "check %.1f ms, outcomes %s" % (el * 1e3, outcomes)


@case
async def liveness_wrong_endpoint_and_departed():
    resp = Responder("ML-DSA-44", seq=3)
    server, port, outcomes = await net.run_node_folded(resp, host=LOOP)
    resp.endpoint = "%s:%d" % (LOOP, port)
    other = "%s:%d" % (LOOP, port + 1)
    live, _, d = await net.check_liveness_folded(b"\x02" * 32, resp.node_id,
                                                 other, LOOP, port, timeout=2.0)
    assert live is None and d == "responder-refused", d
    server.close()
    await asyncio.sleep(0.05)
    t0 = time.perf_counter()
    live2, _, d2 = await net.check_liveness_folded(b"\x02" * 32, resp.node_id,
                                                   resp.endpoint, LOOP, port,
                                                   timeout=TAU)
    wall = time.perf_counter() - t0
    assert live2 is None and wall < TAU + SLACK, (d2, wall)
    return "other endpoint %s, departed %s after %.3f s" % (d, d2, wall)


@case
async def liveness_and_promotion_proofs_do_not_cross():
    resp = Responder("ML-DSA-44", endpoint="203.0.113.1:30303", seq=4)
    ini, ch = b"\x03" * 32, os.urandom(CHALLENGE_BYTES)
    with oqs.KeyEncapsulation(KEM) as kem:
        ek = kem.generate_keypair()
        ct, ss = oqs.KeyEncapsulation(KEM).encap_secret(ek)
    cb = channel_binding(ss, ct, ek)
    announced, live_proof = resp.prove_liveness(ini, ch, ct, cb)
    promo_proof = resp.authorise_and_prove(ini, ch, announced, ct, cb)
    assert verify_liveness(resp.node_id, resp.algorithm, resp.pk, ini, ch,
                           announced, ct, cb, live_proof) is not None
    assert verify_promotion(resp.node_id, resp.algorithm, resp.pk, ini, ch,
                            announced, ct, cb, promo_proof)
    cross1 = verify_promotion(resp.node_id, resp.algorithm, resp.pk, ini, ch,
                              announced, ct, cb, live_proof)
    cross2 = verify_liveness(resp.node_id, resp.algorithm, resp.pk, ini, ch,
                             announced, ct, cb, promo_proof)
    assert cross1 is False and cross2 is None
    assert transcript(ini, resp.node_id, ch, announced, resp.algorithm, ct, cb) != \
        transcript_live(ini, resp.node_id, ch, announced, resp.algorithm, ct, cb)
    return "liveness proof as promotion %s, promotion proof as liveness %s" % (
        cross1, cross2)


def main():
    for fn in CASES:
        detail = asyncio.run(fn())
        print("  %-42s pass  %s" % (fn.__name__, detail))
    print("%d of %d deadline and liveness checks pass" % (len(CASES), len(CASES)))


if __name__ == "__main__":
    main()
