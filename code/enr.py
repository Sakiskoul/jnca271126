import ipaddress

import oqs
from Crypto.Hash import keccak


try:
    from cryptography.hazmat.primitives.asymmetric import (ec,
                                                           utils as asym_utils)
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidSignature
except ImportError:
    ec = asym_utils = hashes = None

    class InvalidSignature(Exception):
        pass
import rlp_codec as rlp
MAX_RECORD_SIZE = 300
MAX_PACKET_SIZE = 1280


NODE_ID_BITS = 256


def keccak256(data: bytes) -> bytes:
    h = keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()
def _pairs_to_items(pairs):
    out = []
    for key in sorted(pairs):
        out.append(key)
        out.append(pairs[key])
    return out


class Record:
    def __init__(self, seq: int, pairs: dict, signature: bytes):
        self.seq = seq
        self.pairs = dict(pairs)
        self.signature = signature

    def content_items(self):
        return [rlp.to_bytes_be(self.seq)] + _pairs_to_items(self.pairs)

    def encode(self) -> bytes:
        return rlp.encode([self.signature] + self.content_items())

    def size(self) -> int:
        return len(self.encode())

    def fits(self) -> bool:
        return self.size() <= MAX_RECORD_SIZE

    @classmethod
    def decode(cls, blob: bytes) -> "Record":
        items = rlp.decode(blob)
        if not isinstance(items, list) or len(items) < 2:
            raise ValueError("not a record")
        signature, seq = items[0], rlp.from_bytes_be(items[1])
        rest = items[2:]
        if len(rest) % 2:
            raise ValueError("odd number of key and value items")
        pairs = {rest[i]: rest[i + 1] for i in range(0, len(rest), 2)}
        return cls(seq, pairs, signature)


def _content_hash(seq: int, pairs: dict) -> bytes:
    return keccak256(rlp.encode([rlp.to_bytes_be(seq)] + _pairs_to_items(pairs)))


def base_pairs(ip: str, udp: int, tcp: int, scheme: bytes) -> dict:
    return {
        b"id": scheme,
        b"ip": ipaddress.IPv4Address(ip).packed,
        b"tcp": rlp.to_bytes_be(tcp),
        b"udp": rlp.to_bytes_be(udp),
    }


class V4Identity:
    scheme = b"v4"
    key_field = b"secp256k1"

    def __init__(self, private_key=None):
        if ec is None:
            raise RuntimeError("the deployed identity needs the "
                               "cryptography package")
        self.sk = private_key or ec.generate_private_key(ec.SECP256K1())

    def public_bytes(self) -> bytes:
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat)
        return self.sk.public_key().public_bytes(
            Encoding.X962, PublicFormat.CompressedPoint)
    def node_id(self) -> bytes:
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat)
        uncompressed = self.sk.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint)
        return keccak256(uncompressed[1:])

    def sign(self, digest: bytes) -> bytes:
        der = self.sk.sign(digest, ec.ECDSA(asym_utils.Prehashed(hashes.SHA256())))
        r, s = asym_utils.decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify(self, digest: bytes, signature: bytes) -> bool:
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        der = asym_utils.encode_dss_signature(r, s)
        try:
            self.sk.public_key().verify(
                der, digest, ec.ECDSA(asym_utils.Prehashed(hashes.SHA256())))
            return True
        except InvalidSignature:
            return False

    def build(self, ip="203.0.113.7", udp=30303, tcp=30303, seq=1) -> Record:
        pairs = base_pairs(ip, udp, tcp, self.scheme)
        pairs[self.key_field] = self.public_bytes()
        return Record(seq, pairs, self.sign(_content_hash(seq, pairs)))


class PQIdentity:
    scheme = b"pq1"
    key_field = b"pqpk"

    def __init__(self, algorithm: str):
        self.algorithm = algorithm
        self.signer = oqs.Signature(algorithm)
        self.pk = self.signer.generate_keypair()

    def node_id(self) -> bytes:
        return keccak256(self.pk)

    def build(self, ip="203.0.113.7", udp=30303, tcp=30303, seq=1) -> Record:
        pairs = base_pairs(ip, udp, tcp, self.scheme)
        pairs[self.key_field] = self.pk
        pairs[b"pqalg"] = self.algorithm.encode()
        digest = _content_hash(seq, pairs)
        return Record(seq, pairs, self.signer.sign(digest))
    def verify(self, record: Record) -> bool:
        digest = _content_hash(record.seq, record.pairs)
        alg = record.pairs[b"pqalg"].decode()
        with oqs.Signature(alg) as verifier:
            return verifier.verify(digest, record.signature,
                                   record.pairs[self.key_field])


class HermesIdentity:
    scheme = b"hpq"

    def __init__(self, algorithm: str, signer=None, pk: bytes = None):
        self.algorithm = algorithm
        if (signer is None) != (pk is None):
            raise ValueError("pass both signer and pk, or neither")
        if signer is None:
            signer = oqs.Signature(algorithm)
            pk = signer.generate_keypair()
        self.signer = signer
        self.pk = pk

    def node_id(self) -> bytes:
        from hermes_session import commitment
        return commitment(self.algorithm, self.pk)
    def build(self, ip="203.0.113.7", udp=30303, tcp=30303, seq=1) -> Record:
        pairs = base_pairs(ip, udp, tcp, self.scheme)
        pairs[b"nid"] = self.node_id()
        return Record(seq, pairs, b"")
    @staticmethod
    def parse_node_id(record: Record) -> bytes:
        return record.pairs[b"nid"]

    @staticmethod
    def parse_hint(record: Record):
        ip = str(ipaddress.IPv4Address(record.pairs[b"ip"]))
        tcp = rlp.from_bytes_be(record.pairs[b"tcp"])
        return (record.pairs[b"nid"], "%s:%d" % (ip, tcp), record.seq)
