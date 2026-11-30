import asyncio
import random
import time

import oqs

from hermes_session import (ABORT, HELLO, KEMCT, KEM, OFFER, PROOF,
                            CHALLENGE_BYTES, HandshakeError, channel_binding,
                            encode_hint, frame, pack_fields, read_frame,
                            unpack_fields, verify_liveness, verify_promotion)
import os


class InboundBudget:
    def __init__(self, per_period: int = 8, concurrent: int = 2):
        self.per_period = per_period
        self.concurrent = concurrent
        self.spent = 0
        self.in_flight = 0
        self.admitted = 0
        self.refused_budget = 0
        self.refused_concurrent = 0
        self.refused_unauthorised = 0
        self.peak_in_flight = 0
    def begin_period(self):
        self.spent = 0

    def acquire(self):
        if self.in_flight >= self.concurrent:
            self.refused_concurrent += 1
            return False
        if self.spent >= self.per_period:
            self.refused_budget += 1
            return False
        self.spent += 1
        self.in_flight += 1
        self.admitted += 1
        self.peak_in_flight = max(self.peak_in_flight, self.in_flight)
        return True

    def release(self):
        self.in_flight = max(0, self.in_flight - 1)

    def snapshot(self):
        return {"admitted": self.admitted,
                "refused_budget": self.refused_budget,
                "refused_concurrent": self.refused_concurrent,
                "refused_unauthorised": self.refused_unauthorised,
                "peak_in_flight": self.peak_in_flight,
                "in_flight": self.in_flight}


UNLIMITED = None


class Link:
    def __init__(self, delay_ms: float = 0.0, jitter_ms: float = 0.0,
                 loss: float = 0.0, rng: random.Random = None):
        self.delay_ms = delay_ms
        self.jitter_ms = jitter_ms
        self.loss = loss
        self.rng = rng or random.Random(0)

    async def send(self, writer, data: bytes) -> bool:
        if self.loss and self.rng.random() < self.loss:
            return False
        if self.delay_ms or self.jitter_ms:
            wait = self.delay_ms + self.rng.uniform(0, self.jitter_ms)
            await asyncio.sleep(wait / 1000.0)
        writer.write(data)
        await writer.drain()
        return True


IDEAL = Link()


async def serve_promotion(responder, reader, writer, link=IDEAL,
                          budget=UNLIMITED):
    charged = False
    try:
        kind, body = await read_frame(reader)
        if kind != HELLO:
            raise HandshakeError("expected HELLO")
        initiator_id, challenge, hint = unpack_fields(body, 3)
        if not responder.authorises(hint):
            responder.refusals += 1
            if budget is not None:
                budget.refused_unauthorised += 1
            raise HandshakeError("hint is not the announcement this node makes")
        if budget is not None:
            if not budget.acquire():
                raise HandshakeError("responder inbound budget exhausted")
            charged = True

        with oqs.KeyEncapsulation(KEM) as kem:
            ek = kem.generate_keypair()
            if not await link.send(writer, frame(OFFER, pack_fields(
                    responder.algorithm.encode(), responder.pk, ek))):
                return "dropped-offer"

            kind, body = await read_frame(reader)
            if kind != KEMCT:
                raise HandshakeError("expected KEMCT")
            (ct,) = unpack_fields(body, 1)
            if len(ct) != kem.details["length_ciphertext"]:
                raise HandshakeError("ciphertext length is not the profile KEM")
            shared = kem.decap_secret(ct)

        cb = channel_binding(shared, ct, ek)
        proof = responder.authorise_and_prove(initiator_id, challenge, hint,
                                              ct, cb)
        if not await link.send(writer, frame(PROOF, pack_fields(proof))):
            return "dropped-proof"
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
        if charged and budget is not None:
            budget.release()
        try:
            writer.close()
        except Exception:
            pass


async def run_responder(responder, host="127.0.0.1", port=0, link=IDEAL,
                        budget=UNLIMITED):
    outcomes = []

    async def handle(reader, writer):
        outcomes.append(await serve_promotion(responder, reader, writer, link,
                                              budget))

    server = await asyncio.start_server(handle, host, port)
    bound = server.sockets[0].getsockname()[1]
    return server, bound, outcomes


async def promote(initiator_id: bytes, node_id: bytes, endpoint: str,
                  seq: int, host: str, port: int, link=IDEAL,
                  timeout: float = 2.0, phases: dict = None):
    started = time.perf_counter()
    return await within_deadline(
        _promote(initiator_id, node_id, endpoint, seq, host, port, link,
                 phases, started), timeout, started)


async def _promote(initiator_id, node_id, endpoint, seq, host, port, link,
                   phases, started):
    def mark(name, t0):
        if phases is not None:
            phases.setdefault(name, []).append((time.perf_counter() - t0) * 1000.0)
    hint = encode_hint(node_id, endpoint, seq)
    challenge = os.urandom(CHALLENGE_BYTES)
    writer = None
    try:
        t_connect = time.perf_counter()
        reader, writer = await asyncio.open_connection(host, port)
        mark("connect", t_connect)
        t_leg = time.perf_counter()
        if not await link.send(writer, frame(HELLO, pack_fields(
                initiator_id, challenge, hint))):
            return False, time.perf_counter() - started, "dropped-hello"

        kind, body = await read_frame(reader)
        mark("hello_to_offer", t_leg)
        if kind == ABORT:
            return False, time.perf_counter() - started, "responder-refused"
        if kind != OFFER:
            return False, time.perf_counter() - started, "unexpected-message"
        alg_bytes, pk, ek = unpack_fields(body, 3)
        algorithm = alg_bytes.decode()

        with oqs.KeyEncapsulation(KEM) as kem:
            if len(ek) != kem.details["length_public_key"]:
                return False, time.perf_counter() - started, "bad-kem-key"
            ct, shared = kem.encap_secret(ek)
        if not await link.send(writer, frame(KEMCT, pack_fields(ct))):
            return False, time.perf_counter() - started, "dropped-ct"

        t_leg2 = time.perf_counter()
        kind, body = await read_frame(reader)
        mark("ct_to_proof", t_leg2)
        if kind == ABORT:
            return False, time.perf_counter() - started, "responder-refused"
        if kind != PROOF:
            return False, time.perf_counter() - started, "unexpected-message"
        (proof,) = unpack_fields(body, 1)

        t_verify = time.perf_counter()
        cb = channel_binding(shared, ct, ek)
        ok = verify_promotion(node_id, algorithm, pk, initiator_id, challenge,
                              hint, ct, cb, proof)
        mark("verify", t_verify)
        return ok, time.perf_counter() - started, "verified" if ok else "bad-proof"
    except (asyncio.IncompleteReadError, ConnectionError, OSError,
            HandshakeError) as exc:
        return False, time.perf_counter() - started, "transport: %s" % type(exc).__name__
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


def handshake_bytes(responder) -> dict:
    with oqs.KeyEncapsulation(KEM) as kem:
        ek = kem.generate_keypair()
        ct, _ = kem.encap_secret(ek)
    proof_len = oqs.Signature(responder.algorithm).details["length_signature"]
    hint = responder.announcement()
    hello = frame(HELLO, pack_fields(b"\x00" * 32, b"\x00" * CHALLENGE_BYTES,
                                     hint))
    offer = frame(OFFER, pack_fields(responder.algorithm.encode(),
                                     responder.pk, ek))
    kemct = frame(KEMCT, pack_fields(ct))
    proof = frame(PROOF, pack_fields(b"\x00" * proof_len))
    return {
        "hello": len(hello), "offer": len(offer),
        "kemct": len(kemct), "proof": len(proof),
        "initiator_total": len(hello) + len(kemct),
        "responder_total": len(offer) + len(proof),
        "total": len(hello) + len(offer) + len(kemct) + len(proof),
    }


HELLO1 = 0x11
PROOF1 = 0x12


with oqs.KeyEncapsulation(KEM) as _kem:
    EK_BYTES = _kem.details["length_public_key"]
    CT_BYTES = _kem.details["length_ciphertext"]


async def serve_promotion_folded(responder, reader, writer, link=IDEAL,
                                 budget=UNLIMITED):
    charged = False
    try:
        kind, body = await read_frame(reader)
        if kind != HELLO1:
            raise HandshakeError("expected folded HELLO")
        initiator_id, challenge, hint, ek = unpack_fields(body, 4)
        if not responder.authorises(hint):
            responder.refusals += 1
            if budget is not None:
                budget.refused_unauthorised += 1
            raise HandshakeError("hint is not the announcement this node makes")
        if budget is not None:
            if not budget.acquire():
                raise HandshakeError("responder inbound budget exhausted")
            charged = True

        if len(ek) != EK_BYTES:
            raise HandshakeError("encapsulation key is not the profile KEM")
        with oqs.KeyEncapsulation(KEM) as kem:
            ct, shared = kem.encap_secret(ek)
        cb = channel_binding(shared, ct, ek)
        proof = responder.authorise_and_prove(initiator_id, challenge, hint,
                                              ct, cb)
        if not await link.send(writer, frame(PROOF1, pack_fields(
                responder.algorithm.encode(), responder.pk, ct, proof))):
            return "dropped-proof"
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
        if charged and budget is not None:
            budget.release()
        try:
            writer.close()
        except Exception:
            pass
async def run_responder_folded(responder, host="127.0.0.1", port=0,
                               link=IDEAL, budget=UNLIMITED):
    outcomes = []

    async def handle(reader, writer):
        outcomes.append(await serve_promotion_folded(responder, reader,
                                                     writer, link, budget))
    server = await asyncio.start_server(handle, host, port)
    return server, server.sockets[0].getsockname()[1], outcomes


async def within_deadline(coro, timeout: float, started: float):
    try:
        return await asyncio.wait_for(coro, timeout)
    except asyncio.TimeoutError:
        return False, time.perf_counter() - started, "timeout"


def _count(meter, key, n):
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


async def promote_folded(initiator_id: bytes, node_id: bytes, endpoint: str,
                         seq: int, host: str, port: int, link=IDEAL,
                         timeout: float = 2.0, phases: dict = None,
                         meter: dict = None):
    started = time.perf_counter()
    return await within_deadline(
        _promote_folded(initiator_id, node_id, endpoint, seq, host, port,
                        link, phases, started, meter), timeout, started)


async def _promote_folded(initiator_id, node_id, endpoint, seq, host, port,
                          link, phases, started, meter=None):
    def mark(name, t0):
        if phases is not None:
            phases.setdefault(name, []).append(
                (time.perf_counter() - t0) * 1000.0)

    hint = encode_hint(node_id, endpoint, seq)
    challenge = os.urandom(CHALLENGE_BYTES)
    writer = None
    kem = oqs.KeyEncapsulation(KEM)
    try:
        ek = kem.generate_keypair()
        t_connect = time.perf_counter()
        reader, writer = await asyncio.open_connection(host, port)
        mark("connect", t_connect)

        t_leg = time.perf_counter()
        hello = frame(HELLO1, pack_fields(initiator_id, challenge, hint, ek))
        if not await link.send(writer, hello):
            return False, time.perf_counter() - started, "dropped-hello"
        _count(meter, "sent", len(hello))
        kind, body = await read_frame(reader)
        _count(meter, "recv", 5 + len(body))
        mark("hello_to_proof", t_leg)
        if kind == ABORT:
            return False, time.perf_counter() - started, "responder-refused"
        if kind != PROOF1:
            return False, time.perf_counter() - started, "unexpected-message"
        alg_bytes, pk, ct, proof = unpack_fields(body, 4)

        t_verify = time.perf_counter()
        if len(ct) != CT_BYTES:
            return False, time.perf_counter() - started, "bad-ciphertext"
        shared = kem.decap_secret(ct)
        cb = channel_binding(shared, ct, ek)
        ok = verify_promotion(node_id, alg_bytes.decode(), pk, initiator_id,
                              challenge, hint, ct, cb, proof)
        mark("verify", t_verify)
        return (ok, time.perf_counter() - started,
                "verified" if ok else "bad-proof")
    except (asyncio.IncompleteReadError, ConnectionError, OSError,
            HandshakeError) as exc:
        return (False, time.perf_counter() - started,
                "transport: %s" % type(exc).__name__)
    finally:
        kem.free()
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


LIVE1 = 0x13
LIVEP1 = 0x14


async def serve_liveness_folded(responder, body, writer, link=IDEAL,
                                budget=UNLIMITED):
    initiator_id, challenge, node_id, endpoint, ek = unpack_fields(body, 5)
    if node_id != responder.node_id or endpoint.decode() != responder.endpoint:
        responder.refusals += 1
        raise HandshakeError("check is not addressed to this node's endpoint")
    if len(ek) != EK_BYTES:
        raise HandshakeError("encapsulation key is not the profile KEM")
    with oqs.KeyEncapsulation(KEM) as kem:
        ct, shared = kem.encap_secret(ek)
    cb = channel_binding(shared, ct, ek)
    announced, proof = responder.prove_liveness(initiator_id, challenge, ct, cb)
    if not await link.send(writer, frame(LIVEP1, pack_fields(
            responder.algorithm.encode(), responder.pk, ct, announced, proof))):
        return "dropped-proof"
    return "live"


async def check_liveness_folded(initiator_id: bytes, node_id: bytes,
                                endpoint: str, host: str, port: int,
                                link=IDEAL, timeout: float = 2.0,
                                meter: dict = None):
    started = time.perf_counter()
    out = await within_deadline(
        _check_liveness_folded(initiator_id, node_id, endpoint, host, port,
                               link, started, meter), timeout, started)
    if out[0] is False:
        return None, out[1], out[2]
    return out


async def _check_liveness_folded(initiator_id, node_id, endpoint, host, port,
                                 link, started, meter=None):
    challenge = os.urandom(CHALLENGE_BYTES)
    writer = None
    kem = oqs.KeyEncapsulation(KEM)
    try:
        ek = kem.generate_keypair()
        reader, writer = await asyncio.open_connection(host, port)
        request = frame(LIVE1, pack_fields(initiator_id, challenge, node_id,
                                           endpoint.encode(), ek))
        if not await link.send(writer, request):
            return False, time.perf_counter() - started, "dropped-check"
        _count(meter, "sent", len(request))
        kind, body = await read_frame(reader)
        _count(meter, "recv", 5 + len(body))
        if kind == ABORT:
            return False, time.perf_counter() - started, "responder-refused"
        if kind != LIVEP1:
            return False, time.perf_counter() - started, "unexpected-message"
        alg_bytes, pk, ct, announced, proof = unpack_fields(body, 5)
        if len(ct) != CT_BYTES:
            return False, time.perf_counter() - started, "bad-ciphertext"
        shared = kem.decap_secret(ct)
        cb = channel_binding(shared, ct, ek)
        statement = verify_liveness(node_id, alg_bytes.decode(), pk,
                                    initiator_id, challenge, announced, ct,
                                    cb, proof)
        if statement is None or statement[1] != endpoint:
            return False, time.perf_counter() - started, "bad-proof"
        return statement, time.perf_counter() - started, "live"
    except (asyncio.IncompleteReadError, ConnectionError, OSError,
            HandshakeError) as exc:
        return (False, time.perf_counter() - started,
                "transport: %s" % type(exc).__name__)
    finally:
        kem.free()
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass
async def serve_folded(responder, reader, writer, link=IDEAL, budget=UNLIMITED):
    try:
        kind, body = await read_frame(reader)
    except (asyncio.IncompleteReadError, ConnectionError, HandshakeError):
        try:
            writer.close()
        except Exception:
            pass
        return "peer-gone"
    if kind == LIVE1:
        try:
            return await serve_liveness_folded(responder, body, writer, link,
                                               budget)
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
    return await serve_promotion_folded(responder, _Replay(kind, body, reader),
                                        writer, link, budget)

class _Replay:
    def __init__(self, kind, body, reader):
        self.first = frame(kind, body)
        self.reader = reader

    async def readexactly(self, n):
        if self.first:
            head, self.first = self.first[:n], self.first[n:]
            if len(head) < n:
                head += await self.reader.readexactly(n - len(head))
            return head
        return await self.reader.readexactly(n)


async def run_node_folded(responder, host="127.0.0.1", port=0, link=IDEAL,
                          budget=UNLIMITED):
    outcomes = []

    async def handle(reader, writer):
        outcomes.append(await serve_folded(responder, reader, writer, link,
                                           budget))

    server = await asyncio.start_server(handle, host, port)
    return server, server.sockets[0].getsockname()[1], outcomes


def liveness_bytes_folded(responder) -> dict:
    with oqs.KeyEncapsulation(KEM) as kem:
        ek = kem.generate_keypair()
        ct, _ = kem.encap_secret(ek)
    proof_len = oqs.Signature(responder.algorithm).details["length_signature"]
    request = frame(LIVE1, pack_fields(b"\x00" * 32, b"\x00" * CHALLENGE_BYTES,
                                       responder.node_id,
                                       responder.endpoint.encode(), ek))
    answer = frame(LIVEP1, pack_fields(responder.algorithm.encode(),
                                       responder.pk, ct,
                                       responder.announcement(),
                                       b"\x00" * proof_len))
    return {"request": len(request), "answer": len(answer),
            "total": len(request) + len(answer)}


def handshake_bytes_folded(responder) -> dict:
    with oqs.KeyEncapsulation(KEM) as kem:
        ek = kem.generate_keypair()
        ct, _ = kem.encap_secret(ek)
    proof_len = oqs.Signature(responder.algorithm).details["length_signature"]
    hello = frame(HELLO1, pack_fields(b"\x00" * 32, b"\x00" * CHALLENGE_BYTES,
                                      responder.announcement(), ek))
    proof = frame(PROOF1, pack_fields(responder.algorithm.encode(),
                                      responder.pk, ct,
                                      b"\x00" * proof_len))
    return {"hello": len(hello), "proof": len(proof),
            "initiator_total": len(hello), "responder_total": len(proof),
            "total": len(hello) + len(proof)}
