import asyncio
import hashlib
import hmac
import os
import time

import oqs

from hermes_session import (ABORT, HandshakeError, channel_binding, commitment,
                            encode_hint, frame, hkdf, lp, pack_fields,
                            read_frame, transcript, unpack_fields)

KEM_ID = "ML-KEM-768"
HELLO_K, OFFER_K, ENCAP_K, TAG_K = 0x21, 0x22, 0x23, 0x24
LABEL = b"HERMES-PQ/1 kem-auth"


class KemResponder:
    def __init__(self, endpoint="", seq=1):
        self.kem = oqs.KeyEncapsulation(KEM_ID)
        self.pk = self.kem.generate_keypair()
        self.node_id = commitment(KEM_ID, self.pk)
        self.endpoint = endpoint
        self.seq = seq

    def announcement(self):
        return encode_hint(self.node_id, self.endpoint, self.seq)


def tag_key(ss, ct, pk):
    return hkdf(ss, LABEL + lp(ct) + lp(pk))


async def serve(resp, reader, writer):
    try:
        kind, body = await read_frame(reader)
        if kind != HELLO_K:
            raise HandshakeError("expected HELLO_K")
        initiator_id, challenge, hint = unpack_fields(body, 3)
        if hint != resp.announcement():
            raise HandshakeError("not the current announcement")
        writer.write(frame(OFFER_K, pack_fields(KEM_ID.encode(), resp.pk)))
        await writer.drain()
        kind, body = await read_frame(reader)
        if kind != ENCAP_K:
            raise HandshakeError("expected ENCAP_K")
        (ct,) = unpack_fields(body, 1)
        if len(ct) != resp.kem.details["length_ciphertext"]:
            raise HandshakeError("ciphertext length")
        ss = resp.kem.decap_secret(ct)
        key = tag_key(ss, ct, resp.pk)
        t = transcript(initiator_id, resp.node_id, challenge, hint, KEM_ID, ct, key)
        tag = hmac.new(key, t, hashlib.sha256).digest()
        writer.write(frame(TAG_K, pack_fields(tag)))
        await writer.drain()
        return "proved"
    except HandshakeError as exc:
        try:
            writer.write(frame(ABORT, b""))
            await writer.drain()
        except Exception:
            pass
        return "refused: %s" % exc
    except (asyncio.IncompleteReadError, ConnectionError):
        return "peer-gone"
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def run_responder(resp, host="127.0.0.1", port=0):
    outcomes = []

    async def handle(r, w):
        outcomes.append(await serve(resp, r, w))
    server = await asyncio.start_server(handle, host, port)
    port = server.sockets[0].getsockname()[1]
    resp.endpoint = "%s:%d" % (host, port)
    return server, port, outcomes


async def promote(initiator_id, node_id, endpoint, seq, host, port, timeout=2.0,
                  counters=None):
    started = time.perf_counter()
    try:
        return await asyncio.wait_for(
            _promote(initiator_id, node_id, endpoint, seq, host, port,
                     counters, started), timeout)
    except asyncio.TimeoutError:
        return False, time.perf_counter() - started, "timeout"


async def _promote(initiator_id, node_id, endpoint, seq, host, port, counters,
                   started):
    hint = encode_hint(node_id, endpoint, seq)
    challenge = os.urandom(32)
    writer = None
    try:
        reader, writer = await asyncio.open_connection(host, port)
        m1 = frame(HELLO_K, pack_fields(initiator_id, challenge, hint))
        writer.write(m1)
        await writer.drain()
        kind, body = await read_frame(reader)
        if kind != OFFER_K:
            return False, time.perf_counter() - started, "refused"
        alg, pk = unpack_fields(body, 2)
        if commitment(alg.decode(), pk) != node_id:
            return False, time.perf_counter() - started, "bad-commitment"
        with oqs.KeyEncapsulation(alg.decode()) as kem:
            ct, ss = kem.encap_secret(pk)
        m3 = frame(ENCAP_K, pack_fields(ct))
        writer.write(m3)
        await writer.drain()
        kind, body2 = await read_frame(reader)
        if kind != TAG_K:
            return False, time.perf_counter() - started, "refused"
        (tag,) = unpack_fields(body2, 1)
        key = tag_key(ss, ct, pk)
        t = transcript(initiator_id, node_id, challenge, hint, alg.decode(), ct, key)
        ok = hmac.compare_digest(tag, hmac.new(key, t, hashlib.sha256).digest())
        if counters is not None:
            counters["up"] = len(m1) + len(m3)
            counters["down"] = 5 + len(body) + 5 + len(body2)
        return ok, time.perf_counter() - started, "verified" if ok else "bad-tag"
    except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
        return False, time.perf_counter() - started, "transport: %s" % type(exc).__name__
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


async def _selftest():
    resp = KemResponder(seq=3)
    server, port, outcomes = await run_responder(resp)
    try:
        c = {}
        ok, el, d = await promote(b"\x01" * 32, resp.node_id, resp.endpoint, 3,
                                  "127.0.0.1", port, counters=c)
        bad, _, d2 = await promote(b"\x01" * 32, resp.node_id, resp.endpoint, 4,
                                   "127.0.0.1", port)
        print("kem-auth honest:", ok, d, "%.2f ms" % (el * 1e3), c, "| wrong seq:", bad, d2)
        return ok and not bad
    finally:
        server.close()


if __name__ == "__main__":
    raise SystemExit(0 if asyncio.run(_selftest()) else 1)
