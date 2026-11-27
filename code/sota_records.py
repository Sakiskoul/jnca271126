import enr
import ipaddress
import oqs
import rlp_codec as rlp


def build_records(algorithm, count):
    out = []
    for i in range(count):
        identity = enr.PQIdentity(algorithm)
        record = identity.build(ip="203.0.113.%d" % (7 + i % 200), seq=1)
        out.append((identity, record, record.encode()))
    return out


def verify_stream(blob, expected):
    if expected == 0:
        return len(blob) > 0
    count, pos = 0, 0
    while pos < len(blob):
        item, pos = rlp._decode_item(blob, pos)
        if not isinstance(item, list) or len(item) < 2:
            return False
        signature, content = item[0], item[1:]
        pairs = dict(zip(content[1::2], content[2::2]))
        if enr.PQIdentity.key_field not in pairs or b"pqalg" not in pairs:
            return False
        digest = enr.keccak256(rlp.encode(content))
        with oqs.Signature(pairs[b"pqalg"].decode()) as v:
            if not v.verify(digest, signature, pairs[enr.PQIdentity.key_field]):
                return False
        count += 1
    return count == expected


class Delivered:
    def __init__(self, blob, records):
        self.blob = blob
        self.records = records

    def __len__(self):
        return len(self.blob)

    def verify(self, received):
        return verify_stream(received, self.records)


def single(algorithm="ML-DSA-44"):
    return Delivered(build_records(algorithm, 1)[0][2], 1)


def bucket(algorithm="ML-DSA-44", k=16):
    built = build_records(algorithm, k)
    return Delivered(b"".join(b for _, _, b in built), k)

def hermes_bucket(algorithm="ML-DSA-44", k=16):
    blob = b"".join(enr.HermesIdentity(algorithm)
                    .build(ip="203.0.113.%d" % (7 + i)).encode()
                    for i in range(k))
    return Delivered(blob, 0)


def from_responders(responders):
    blobs = []
    for responder in responders:
        host, port = responder.endpoint.rsplit(":", 1)
        pairs = enr.base_pairs(host, int(port), int(port), enr.PQIdentity.scheme)
        pairs[enr.PQIdentity.key_field] = responder.pk
        pairs[b"pqalg"] = responder.algorithm.encode()
        digest = enr._content_hash(responder.seq, pairs)
        blobs.append(enr.Record(responder.seq, pairs,
                                responder._signer.sign(digest)).encode())
    return Delivered(b"".join(blobs), len(blobs))


def hints_from_responders(responders):
    blobs = []
    for responder in responders:
        host, port = responder.endpoint.rsplit(":", 1)
        identity = enr.HermesIdentity(responder.algorithm,
                                     responder._signer, responder.pk)
        blobs.append(identity.build(host, int(port), int(port), responder.seq).encode())
    return Delivered(b"".join(blobs), 0)


def decode_hints(blob, expected):
    hints, pos, identities, endpoints = [], 0, set(), set()
    while pos < len(blob):
        start = pos
        item, pos = rlp._decode_item(blob, pos)
        if pos <= start or not isinstance(item, list):
            raise ValueError("malformed hint record")
        record = enr.Record.decode(blob[start:pos])
        if (record.signature or record.pairs.get(b"id") != enr.HermesIdentity.scheme
                or len(record.pairs.get(b"nid", b"")) != 32
                or not 0 <= record.seq < 2**64):
            raise ValueError("invalid discovery hint")
        hint = enr.HermesIdentity.parse_hint(record)
        host, port = hint[1].rsplit(":", 1)
        ipaddress.IPv4Address(host)
        if not 1 <= int(port) <= 65535:
            raise ValueError("invalid promotion port")
        if hint[0] in identities or hint[1] in endpoints:
            raise ValueError("duplicate discovery contact")
        identities.add(hint[0])
        endpoints.add(hint[1])
        hints.append(hint)
    if len(hints) != expected:
        raise ValueError("expected %d hints, received %d" % (expected, len(hints)))
    return hints
