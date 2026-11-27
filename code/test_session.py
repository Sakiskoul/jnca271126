import asyncio
import os
import sys

import oqs

from hermes_net import (IDEAL, promote, promote_folded,
                        run_responder, run_responder_folded)
from hermes_session import (HandshakeError, Responder, commitment, encode_hint,
                            frame, pack_fields, sha3_256, transcript,
                            unpack_fields, verify_promotion)

CASES = []


def case(name):
    def wrap(fn):
        CASES.append((name, fn))
        return fn
    return wrap


async def with_responder(responder, body, link=IDEAL):
    server, port, outcomes = await run_responder(responder, link=link)
    try:
        return await body(port), outcomes
    finally:
        server.close()
        await server.wait_closed()


@case("an honest promotion completes and verifies")
async def honest():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    me = os.urandom(32)

    async def body(port):
        return await promote(me, r.node_id, r.endpoint, r.seq,
                             "127.0.0.1", port)
    (ok, secs, detail), _ = await with_responder(r, body)
    return ok and detail == "verified", "%s in %.1f ms" % (detail, secs * 1000)


@case("a wrong endpoint is refused, not signed")
async def wrong_endpoint():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    me = os.urandom(32)

    async def body(port):
        return await promote(me, r.node_id, "198.51.100.9:30303", r.seq,
                             "127.0.0.1", port)
    (ok, _, detail), _ = await with_responder(r, body)
    return (not ok) and r.refusals == 1, "%s, refusals=%d" % (detail, r.refusals)


@case("a maximum sequence number is refused, not signed")
async def max_seq():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    me = os.urandom(32)

    async def body(port):
        return await promote(me, r.node_id, r.endpoint, 2 ** 64 - 1,
                             "127.0.0.1", port)
    (ok, _, detail), _ = await with_responder(r, body)
    return (not ok) and r.refusals == 1, "%s, refusals=%d" % (detail, r.refusals)


@case("a proof from one session does not verify in another")
async def cross_session():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    me = os.urandom(32)
    hint = encode_hint(r.node_id, r.endpoint, r.seq)
    c1, c2 = os.urandom(32), os.urandom(32)
    ct, cb1, cb2 = os.urandom(1088), os.urandom(32), os.urandom(32)
    proof = r.authorise_and_prove(me, c1, hint, ct, cb1)
    same = verify_promotion(r.node_id, r.algorithm, r.pk, me, c1, hint, ct,
                            cb1, proof)
    other = verify_promotion(r.node_id, r.algorithm, r.pk, me, c2, hint, ct,
                             cb2, proof)
    return same and not other, "same session %s, other session %s" % (same, other)


@case("a substituted key fails the commitment check")
async def substituted_key():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    me = os.urandom(32)
    hint = encode_hint(r.node_id, r.endpoint, r.seq)
    c, ct, cb = os.urandom(32), os.urandom(1088), os.urandom(32)
    proof = r.authorise_and_prove(me, c, hint, ct, cb)
    with oqs.Signature(r.algorithm) as other:
        rogue_pk = other.generate_keypair()
        rogue_proof = other.sign(sha3_256(
            transcript(me, r.node_id, c, hint, r.algorithm, ct, cb)))
    honest_ok = verify_promotion(r.node_id, r.algorithm, r.pk, me, c, hint,
                                 ct, cb, proof)
    rogue_ok = verify_promotion(r.node_id, r.algorithm, rogue_pk, me, c, hint,
                                ct, cb, rogue_proof)
    return honest_ok and not rogue_ok, "honest %s, rogue %s" % (honest_ok,
                                                                rogue_ok)


@case("changing only the KEM binding invalidates the captured proof")
async def binding_only_mutation():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    me = b"\x01" * 32
    hint = r.announcement()
    challenge, ct, binding = os.urandom(32), os.urandom(1088), os.urandom(32)
    proof = r.authorise_and_prove(me, challenge, hint, ct, binding)
    changed = bytes([binding[0] ^ 1]) + binding[1:]
    accepted = verify_promotion(r.node_id, r.algorithm, r.pk, me, challenge,
                                hint, ct, binding, proof)
    altered = verify_promotion(r.node_id, r.algorithm, r.pk, me, challenge,
                               hint, ct, changed, proof)
    return accepted and not altered, "original %s, only binding altered %s" % (
        accepted, altered)


@case("changing only the challenge invalidates the captured proof")
async def challenge_only_mutation():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    me = b"\x01" * 32
    hint = r.announcement()
    challenge, ct, binding = os.urandom(32), os.urandom(1088), os.urandom(32)
    proof = r.authorise_and_prove(me, challenge, hint, ct, binding)
    changed = bytes([challenge[0] ^ 1]) + challenge[1:]
    accepted = verify_promotion(r.node_id, r.algorithm, r.pk, me, challenge,
                                hint, ct, binding, proof)
    altered = verify_promotion(r.node_id, r.algorithm, r.pk, me, changed,
                               hint, ct, binding, proof)
    return accepted and not altered, "original %s, only challenge altered %s" % (
        accepted, altered)


@case("all truncated field encodings raise HandshakeError")
async def strict_field_boundaries():
    fields = (b"", b"abc", b"\x00\x01\x02")
    valid = pack_fields(*fields)
    assert unpack_fields(valid, 3) == list(fields)
    assert unpack_fields(b"", 0) == []
    invalid = [(valid[:cut], 3) for cut in range(len(valid))]
    invalid += [(b"\xff\xff\xff\xff", 1), (valid + b"\x00", 3),
                (b"", -1), (b"", 1 << 32), (b"", True)]
    refused = 0
    for blob, count in invalid:
        try:
            unpack_fields(blob, count)
        except HandshakeError:
            refused += 1
        else:
            return False, "malformed field encoding was accepted"
    return refused == len(invalid), "%d malformed encodings refused" % refused


@case("a truncated HELLO length word is refused on both socket paths")
async def truncated_hello_is_refused():
    import hermes_net as hn
    from hermes_session import ABORT, HELLO, read_frame
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    successes = []
    for start, kind in ((run_responder, HELLO),
                        (run_responder_folded, hn.HELLO1)):
        budget = hn.InboundBudget(per_period=1, concurrent=1)
        server, port, outcomes = await start(r, budget=budget)
        writer = None
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(frame(kind, b"\x00\x00"))
            await writer.drain()
            result, payload = await asyncio.wait_for(read_frame(reader), 2.0)
            await asyncio.sleep(0)
            successes.append(result == ABORT and payload == b""
                             and budget.admitted == 0
                             and outcomes and outcomes[-1].startswith("refused:"))
        finally:
            if writer is not None:
                writer.close()
                await writer.wait_closed()
            server.close()
            await server.wait_closed()
    return all(successes), "refused before KEM/signature budget: %s" % successes


@case("the algorithm identifier is inside the commitment")
async def algorithm_bound():
    with oqs.Signature("ML-DSA-44") as s:
        pk = s.generate_keypair()
    a = commitment("ML-DSA-44", pk)
    b = commitment("ML-DSA-65", pk)
    return a != b, "same key under two algorithm names gives %s" % (
        "different identifiers" if a != b else "the same identifier")


async def main():
    passed = 0
    for name, fn in CASES:
        ok, detail = await fn()
        print("  %-52s %s   %s" % (name, "pass" if ok else "FAIL", detail))
        passed += bool(ok)
    print("\n%d of %d checks pass" % (passed, len(CASES)))
    return 0 if passed == len(CASES) else 1


async def with_folded(responder, body, link=IDEAL):
    server, port, outcomes = await run_responder_folded(responder, link=link)
    try:
        return await body(port), outcomes
    finally:
        server.close()
        await server.wait_closed()


@case("a folded promotion completes and verifies")
async def folded_honest():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    me = os.urandom(32)

    async def body(port):
        return await promote_folded(me, r.node_id, r.endpoint, r.seq,
                                    "127.0.0.1", port)
    (ok, secs, detail), _ = await with_folded(r, body)
    return ok and detail == "verified", "%s in %.1f ms" % (detail, secs * 1000)


@case("a folded exchange refuses a wrong endpoint on the first message")
async def folded_wrong_endpoint():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    me = os.urandom(32)

    async def body(port):
        return await promote_folded(me, r.node_id, "198.51.100.9:30303",
                                    r.seq, "127.0.0.1", port)
    (ok, _, detail), _ = await with_folded(r, body)
    return (not ok) and r.refusals == 1, "%s, refusals=%d" % (detail,
                                                              r.refusals)


@case("a folded exchange refuses a maximum sequence number")
async def folded_max_seq():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    me = os.urandom(32)

    async def body(port):
        return await promote_folded(me, r.node_id, r.endpoint, 2 ** 64 - 1,
                                    "127.0.0.1", port)
    (ok, _, detail), _ = await with_folded(r, body)
    return (not ok) and r.refusals == 1, "%s, refusals=%d" % (detail,
                                                              r.refusals)


@case("a folded proof does not verify against another initiator")
async def folded_cross_initiator():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    me = os.urandom(32)
    other = os.urandom(32)
    captured = {}
    async def body(port):
        import hermes_net as hn
        real = hn.verify_promotion

        def spy(node_id, algorithm, pk, initiator_id, challenge, hint, ct, cb,
                proof):
            captured.update(algorithm=algorithm, pk=pk, challenge=challenge,
                            hint=hint, ct=ct, cb=cb, proof=proof)
            return real(node_id, algorithm, pk, initiator_id, challenge, hint,
                        ct, cb, proof)
        hn.verify_promotion = spy
        try:
            return await promote_folded(me, r.node_id, r.endpoint, r.seq,
                                        "127.0.0.1", port)
        finally:
            hn.verify_promotion = real

    (ok, _, _), _ = await with_folded(r, body)
    stolen = verify_promotion(r.node_id, captured["algorithm"],
                              captured["pk"], other, captured["challenge"],
                              captured["hint"], captured["ct"],
                              captured["cb"], captured["proof"])
    return ok and not stolen, "honest %s, replayed to another asker %s" % (
        ok, stolen)


@case("an unchanged folded exchange passes through a transparent TCP relay")
async def transparent_relay_is_a_non_goal():
    r = Responder(endpoint="203.0.113.7:30303", seq=7)
    responder_server, responder_port, _ = await run_responder_folded(r)
    relay_tasks = set()

    async def pump(reader, writer):
        try:
            while True:
                data = await reader.read(16384)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    async def relay(reader, writer):
        task = asyncio.current_task()
        relay_tasks.add(task)
        upstream = None
        try:
            upstream_reader, upstream = await asyncio.open_connection(
                "127.0.0.1", responder_port)
            await asyncio.gather(pump(reader, upstream),
                                 pump(upstream_reader, writer))
        finally:
            writer.close()
            if upstream is not None:
                upstream.close()
            relay_tasks.discard(task)

    relay_server = await asyncio.start_server(relay, "127.0.0.1", 0)
    relay_port = relay_server.sockets[0].getsockname()[1]
    try:
        ok, _, detail = await promote_folded(b"\x01" * 32, r.node_id,
                                             r.endpoint, r.seq, "127.0.0.1",
                                             relay_port)
        await asyncio.sleep(0)
        return ok and detail == "verified", "unchanged relayed exchange %s" % detail
    finally:
        relay_server.close()
        responder_server.close()
        await relay_server.wait_closed()
        await responder_server.wait_closed()
        if relay_tasks:
            await asyncio.wait_for(asyncio.gather(*list(relay_tasks)), 2.0)


if __name__ == "__main__":
    sys.exit(asyncio.get_event_loop().run_until_complete(main()))
