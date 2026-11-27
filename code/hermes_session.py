import hashlib
import hmac
import os
import struct

import oqs

DOMAIN = b"HERMES-PQ"
PROTOCOL = b"HERMES-PQ/1"
EXPORTER_LABEL = b"HERMES-PQ/1 exporter"


KEM = "ML-KEM-768"
CHALLENGE_BYTES = 32


HELLO, OFFER, KEMCT, PROOF, ABORT = 1, 2, 3, 4, 5


class HandshakeError(Exception):
    pass


def lp(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def sha3_256(data: bytes) -> bytes:
    return hashlib.new("sha3_256", data).digest()


def commitment(algorithm: str, pk: bytes) -> bytes:
    return sha3_256(DOMAIN + lp(algorithm.encode()) + lp(pk))


def encode_hint(node_id: bytes, endpoint: str, seq: int) -> bytes:
    return lp(node_id) + lp(endpoint.encode()) + struct.pack(">Q", seq)

def hkdf(secret: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(b"\x00" * 32, secret, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def channel_binding(shared_secret: bytes, ct: bytes, ek: bytes) -> bytes:
    return hkdf(shared_secret, EXPORTER_LABEL + lp(ct) + lp(ek))


def transcript(initiator_id: bytes, responder_id: bytes, challenge: bytes,
               hint: bytes, algorithm: str, ct: bytes, cb: bytes) -> bytes:
    return (PROTOCOL
            + lp(b"I") + lp(b"R")
            + lp(initiator_id) + lp(responder_id)
            + lp(challenge) + lp(hint)
            + lp(algorithm.encode()) + lp(ct) + lp(cb))


LIVE_PROTOCOL = b"HERMES-PQ/1 live"


def transcript_live(initiator_id: bytes, responder_id: bytes, challenge: bytes,
                    announced: bytes, algorithm: str, ct: bytes,
                    cb: bytes) -> bytes:
    return (LIVE_PROTOCOL
            + lp(b"I") + lp(b"R")
            + lp(initiator_id) + lp(responder_id)
            + lp(challenge) + lp(announced)
            + lp(algorithm.encode()) + lp(ct) + lp(cb))


def decode_hint(blob: bytes):
    if len(blob) < 8:
        raise HandshakeError("truncated statement")
    node_id, endpoint = unpack_fields(blob[:-8], 2)
    (seq,) = struct.unpack(">Q", blob[-8:])
    return node_id, endpoint.decode(), seq


def frame(kind: int, payload: bytes) -> bytes:
    return struct.pack(">IB", len(payload), kind) + payload


async def read_frame(reader, limit: int = 1 << 20):
    header = await reader.readexactly(5)
    length, kind = struct.unpack(">IB", header)
    if length > limit:
        raise HandshakeError("frame of %d bytes exceeds the limit" % length)
    return kind, await reader.readexactly(length)


def pack_fields(*fields: bytes) -> bytes:
    return b"".join(lp(f) for f in fields)


def unpack_fields(blob: bytes, count: int):
    if type(count) is not int or count < 0:
        raise HandshakeError("invalid field count")
    if count > len(blob) // 4:
        raise HandshakeError("truncated field length")
    out, at = [], 0
    for _ in range(count):
        if len(blob) - at < 4:
            raise HandshakeError("truncated field length")
        (n,) = struct.unpack_from(">I", blob, at)
        at += 4
        if n > len(blob) - at:
            raise HandshakeError("truncated field payload")
        out.append(blob[at:at + n])
        at += n
    if at != len(blob):
        raise HandshakeError("trailing bytes in message")
    return out


class Responder:
    def __init__(self, algorithm: str = "ML-DSA-44", endpoint: str = "",
                 seq: int = 1):
        self.algorithm = algorithm
        self._signer = oqs.Signature(algorithm)
        self.pk = self._signer.generate_keypair()
        self.node_id = commitment(algorithm, self.pk)
        self.endpoint = endpoint
        self.seq = seq
        self.refusals = 0

    def announcement(self) -> bytes:
        return encode_hint(self.node_id, self.endpoint, self.seq)

    def authorises(self, hint: bytes) -> bool:
        return hint == self.announcement()

    def authorise_and_prove(self, initiator_id: bytes, challenge: bytes,
                            hint: bytes, ct: bytes, cb: bytes) -> bytes:
        if not self.authorises(hint):
            self.refusals += 1
            raise HandshakeError("hint is not the announcement this node makes")
        t = transcript(initiator_id, self.node_id, challenge, hint,
                       self.algorithm, ct, cb)
        return self._signer.sign(sha3_256(t))

    def prove_liveness(self, initiator_id: bytes, challenge: bytes,
                       ct: bytes, cb: bytes):
        announced = self.announcement()
        t = transcript_live(initiator_id, self.node_id, challenge, announced,
                            self.algorithm, ct, cb)
        return announced, self._signer.sign(sha3_256(t))


def verify_liveness(node_id: bytes, algorithm: str, pk: bytes,
                    initiator_id: bytes, challenge: bytes, announced: bytes,
                    ct: bytes, cb: bytes, proof: bytes):
    if commitment(algorithm, pk) != node_id:
        return None
    try:
        statement = decode_hint(announced)
    except HandshakeError:
        return None
    if statement[0] != node_id:
        return None
    t = transcript_live(initiator_id, node_id, challenge, announced, algorithm,
                        ct, cb)
    with oqs.Signature(algorithm) as verifier:
        if not verifier.verify(sha3_256(t), proof, pk):
            return None
    return statement


def verify_promotion(node_id: bytes, algorithm: str, pk: bytes,
                     initiator_id: bytes, challenge: bytes, hint: bytes,
                     ct: bytes, cb: bytes, proof: bytes) -> bool:
    if commitment(algorithm, pk) != node_id:
        return False
    t = transcript(initiator_id, node_id, challenge, hint, algorithm, ct, cb)
    with oqs.Signature(algorithm) as verifier:
        return bool(verifier.verify(sha3_256(t), proof, pk))
