import asyncio
import os
import struct

import oqs

import hermes_net as net
from hermes_session import (ABORT, KEM, Responder, channel_binding, commitment,
                            encode_hint, frame, pack_fields, read_frame,
                            unpack_fields, verify_promotion)
from hermes_state import Announcement, Entry, PromotionMachine

LOOP = "127.0.0.1"
CASES = []


def case(fn):
    CASES.append(fn)
    return fn


async def responder_server(resp):
    server, port, outcomes = await net.run_responder_folded(resp, host=LOOP)
    resp.endpoint = "%s:%d" % (LOOP, port)
    return server, port, outcomes


async def proxy(listen_port_holder, target_port, rewrite_hello=None,
                rewrite_proof=None, close_after=None):
    async def handle(cr, cw):
        try:
            if close_after == 0:
                cw.close()
                return
            kind, body = await read_frame(cr)
            if rewrite_hello:
                body = rewrite_hello(body)
            sr, sw = await asyncio.open_connection(LOOP, target_port)
            sw.write(frame(kind, body))
            await sw.drain()
            if close_after == 1:
                sw.close()
                cw.close()
                return
            kind2, body2 = await read_frame(sr)
            if close_after == 2:
                sw.close()
                cw.close()
                return
            if rewrite_proof and kind2 != ABORT:
                body2 = rewrite_proof(body2)
            out = frame(kind2, body2)
            if close_after == 3:
                cw.write(out[:len(out) // 2])
                await cw.drain()
                sw.close()
                cw.close()
                return
            cw.write(out)
            await cw.drain()
            sw.close()
        except Exception:
            pass
        finally:
            try:
                cw.close()
            except Exception:
                pass
    server = await asyncio.start_server(handle, LOOP, 0)
    listen_port_holder.append(server.sockets[0].getsockname()[1])
    return server


async def promote_via(resp, port, initiator=b"\x01" * 32, timeout=3.0):
    return await net.promote_folded(initiator, resp.node_id, resp.endpoint,
                                    resp.seq, LOOP, port, timeout=timeout)


@case
async def concurrent_sessions():
    resp = Responder("ML-DSA-44", seq=7)
    server, port, _ = await responder_server(resp)
    try:
        results = await asyncio.gather(*[
            promote_via(resp, port, initiator=bytes([i]) * 32) for i in range(16)])
        all_ok = all(ok for ok, _, _ in results)


        sessions = []
        for i in (1, 2):
            kem = oqs.KeyEncapsulation(KEM)
            ek = kem.generate_keypair()
            challenge = os.urandom(32)
            hint = resp.announcement()
            r, w = await asyncio.open_connection(LOOP, port)
            w.write(frame(net.HELLO1, pack_fields(bytes([i]) * 32, challenge, hint, ek)))
            await w.drain()
            kind, body = await read_frame(r)
            w.close()
            alg, pk, ct, proof = unpack_fields(body, 4)
            cb = channel_binding(kem.decap_secret(ct), ct, ek)
            kem.free()
            sessions.append((bytes([i]) * 32, challenge, hint, alg.decode(), pk, ct, cb, proof))
        own = [verify_promotion(resp.node_id, s[3], s[4], s[0], s[1], s[2], s[5], s[6], s[7])
               for s in sessions]
        a, b = sessions
        swapped = [verify_promotion(resp.node_id, b[3], b[4], b[0], b[1], b[2], b[5], b[6], a[7]),
                   verify_promotion(resp.node_id, a[3], a[4], a[0], a[1], a[2], a[5], a[6], b[7])]
        ok = all_ok and all(own) and not any(swapped)
        return ok, "16 concurrent verified %s, own %s, swapped %s" % (all_ok, own, swapped)
    finally:
        server.close()
@case
async def transparent_relay():
    resp = Responder("ML-DSA-44", seq=3)
    server, port, _ = await responder_server(resp)
    holder = []
    p = await proxy(holder, port)
    try:
        ok, _, detail = await promote_via(resp, holder[0])
        return ok, "relay of the whole exchange verifies: %s (%s)" % (ok, detail)
    finally:
        p.close()
        server.close()


@case
async def ephemeral_key_substitution():
    resp = Responder("ML-DSA-44", seq=3)
    server, port, _ = await responder_server(resp)
    mitm = oqs.KeyEncapsulation(KEM)
    ek_m = mitm.generate_keypair()

    def swap_ek(body):
        i, c, h, ek = unpack_fields(body, 4)
        return pack_fields(i, c, h, ek_m)
    holder = []
    p = await proxy(holder, port, rewrite_hello=swap_ek)
    try:
        ok, _, detail = await promote_via(resp, holder[0])
        return (not ok) and detail == "bad-proof", "refused %s (%s)" % (not ok, detail)
    finally:
        mitm.free()
        p.close()
        server.close()


@case
async def ciphertext_substitution():
    resp = Responder("ML-DSA-44", seq=3)
    server, port, _ = await responder_server(resp)
    seen = {}

    def keep_ek(body):
        seen["ek"] = unpack_fields(body, 4)[3]
        return body

    def swap_ct(body):
        alg, pk, ct, proof = unpack_fields(body, 4)
        with oqs.KeyEncapsulation(KEM) as k:
            ct2, _ = k.encap_secret(seen["ek"])
        return pack_fields(alg, pk, ct2, proof)
    holder = []
    p = await proxy(holder, port, rewrite_hello=keep_ek, rewrite_proof=swap_ct)
    try:
        ok, _, detail = await promote_via(resp, holder[0])
        return (not ok) and detail == "bad-proof", "refused %s (%s)" % (not ok, detail)
    finally:
        p.close()
        server.close()


@case
async def proof_replay():
    resp = Responder("ML-DSA-44", seq=3)
    server, port, _ = await responder_server(resp)
    captured = {}

    def capture(body):
        captured["proof"] = body
        return body
    holder = []
    p1 = await proxy(holder, port, rewrite_proof=capture)
    try:
        first, _, _ = await promote_via(resp, holder[0])
        holder2 = []
        p2 = await proxy(holder2, port, rewrite_proof=lambda body: captured["proof"])
        try:
            replay, _, detail = await promote_via(resp, holder2[0])
        finally:
            p2.close()
        return first and not replay, "first %s, replayed proof accepted %s (%s)" % (
            first, replay, detail)
    finally:
        p1.close()
        server.close()


@case
async def interruption_at_each_frame():
    resp = Responder("ML-DSA-44", seq=5)
    server, port, _ = await responder_server(resp)
    outcomes = []
    try:
        for k in (0, 1, 2, 3):
            holder = []
            p = await proxy(holder, port, close_after=k)
            try:
                m = PromotionMachine(budget=4)
                m.install(Entry(9, "incumbent", 1))
                m.on_hint(9, resp.endpoint, 5, "src")
                res = {}

                def exchange(cand):
                    return False
                ok, _, detail = await promote_via(resp, holder[0], timeout=1.5)
                res["ok"] = ok
                m.begin_period()
                m.run_promotions(exchange=lambda c: res["ok"])
                kept = m.entries[9].endpoint == "incumbent"
                outcomes.append((k, ok, detail, kept))
            finally:
                p.close()
        good = all((not ok) and kept for _, ok, _, kept in outcomes)
        return good, "; ".join("cut %d: ok=%s %s kept=%s" % o for o in outcomes)
    finally:
        server.close()


@case
async def kem_parameter_downgrade():
    resp = Responder("ML-DSA-44", seq=3)
    server, port, outcomes = await responder_server(resp)
    try:
        with oqs.KeyEncapsulation("ML-KEM-512") as weak:
            ek_weak = weak.generate_keypair()
            r, w = await asyncio.open_connection(LOOP, port)
            w.write(frame(net.HELLO1, pack_fields(b"\x01" * 32, os.urandom(32),
                                                  resp.announcement(), ek_weak)))
            await w.drain()
            try:
                kind, body = await asyncio.wait_for(read_frame(r), 3)
            except Exception:
                kind = None
            w.close()
        await asyncio.sleep(0.2)
        refused = kind == ABORT and outcomes and outcomes[-1].startswith("refused")
        return bool(refused), "responder answered %s, outcome %s" % (
            {ABORT: "ABORT", net.PROOF1: "PROOF", None: "nothing"}.get(kind, kind),
            outcomes[-1] if outcomes else "none")
    finally:
        server.close()


@case
async def signature_scheme_downgrade():
    resp = Responder("ML-DSA-44", seq=3)
    server, port, _ = await responder_server(resp)
    other = oqs.Signature("Falcon-512")
    pk_other = other.generate_keypair()

    def swap_scheme(body):
        alg, pk, ct, proof = unpack_fields(body, 4)
        return pack_fields(b"Falcon-512", pk_other, ct, proof)
    holder = []
    p = await proxy(holder, port, rewrite_proof=swap_scheme)
    try:
        ok, _, detail = await promote_via(resp, holder[0])
        return (not ok), "Falcon-512 key presented for an ML-DSA-44 identifier: accepted %s (%s)" % (ok, detail)
    finally:
        other.free()
        p.close()
        server.close()


@case
async def legacy_peer():
    async def legacy(reader, writer):
        writer.write(b"\x00" * 7)
        await writer.drain()
        writer.close()
    server = await asyncio.start_server(legacy, LOOP, 0)
    port = server.sockets[0].getsockname()[1]
    try:
        resp = Responder("ML-DSA-44", seq=1)
        resp.endpoint = "%s:%d" % (LOOP, port)
        ok, _, detail = await net.promote_folded(b"\x01" * 32, resp.node_id,
                                                 resp.endpoint, 1, LOOP, port,
                                                 timeout=1.5)
        return not ok, "legacy endpoint: accepted %s (%s)" % (ok, detail)
    finally:
        server.close()


async def main():
    passed = 0
    for fn in CASES:
        try:
            ok, detail = await fn()
        except Exception as exc:
            ok, detail = False, "raised %s: %s" % (type(exc).__name__, exc)
        passed += bool(ok)
        print("  %-28s %s  %s" % (fn.__name__, "pass" if ok else "FAIL", detail))
    print("\n%d of %d adversarial session checks pass" % (passed, len(CASES)))
    return 0 if passed == len(CASES) else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
