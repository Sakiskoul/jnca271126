import binascii
import sys

import enr
import oqs
from hermes_session import (DOMAIN, Responder, channel_binding, commitment,
                            encode_hint, lp, sha3_256, transcript,
                            verify_promotion)
from hermes_session import KEM

CASES = []


KAT = binascii.unhexlify(
    "8bb20e59757bfa5a595d8ba823b99743793acea5245458e834f620e45cc87696")


def case(name):
    def wrap(fn):
        CASES.append((name, fn))
        return fn
    return wrap
@case("the commitment matches its known-answer vector")
def known_answer():
    alg, pk = "ML-DSA-44", b"\x00" * 1312
    expected = sha3_256(DOMAIN + lp(alg.encode()) + lp(pk))
    got = commitment(alg, pk)
    ok = got == expected and len(got) == 32 and got == KAT
    return ok, "digest %s, matches the pinned vector %s" % (
        binascii.hexlify(got).decode()[:16], got == KAT)


@case("the encoder and the handshake agree on one identifier")
def encoder_matches_handshake():
    alg = "ML-DSA-44"
    ident = enr.HermesIdentity(alg)
    record = ident.build()
    wire_id = enr.HermesIdentity.parse_node_id(record)
    session_id = commitment(alg, ident.pk)
    return wire_id == session_id and len(wire_id) == 32, \
        "encoder %s, handshake %s" % (
            binascii.hexlify(wire_id).decode()[:16],
            binascii.hexlify(session_id).decode()[:16])


def promote_locally(node_id, algorithm, pk, signer, endpoint="203.0.113.7:1",
                    seq=1, present_alg=None, present_pk=None):
    hint = encode_hint(node_id, endpoint, seq)
    initiator = b"\x03" * 32
    challenge = b"\x04" * 32
    with oqs.KeyEncapsulation(KEM) as kem:
        ek = kem.generate_keypair()
        with oqs.KeyEncapsulation(KEM) as peer:
            ct, shared = peer.encap_secret(ek)
        cb = channel_binding(shared, ct, ek)
    t = transcript(initiator, node_id, challenge, hint, algorithm, ct, cb)
    proof = signer.sign(sha3_256(t))
    return verify_promotion(node_id, present_alg or algorithm,
                            present_pk or pk, initiator, challenge, hint,
                            ct, cb, proof)


@case("a serialized record is promoted using the identifier it transmits")
def serialized_promotion():
    alg = "ML-DSA-44"
    ident = enr.HermesIdentity(alg)
    record = ident.build()
    blob = record.encode()
    parsed = enr.Record.decode(blob)
    wire_id = enr.HermesIdentity.parse_node_id(parsed)
    ok = promote_locally(wire_id, alg, ident.pk, ident.signer)
    return ok, "record %d bytes, identifier taken from the wire, promoted %s" \
        % (len(blob), ok)


@case("the record stays 70 bytes under the canonical commitment")
def size_unchanged():
    sizes = {alg: enr.HermesIdentity(alg).build().size()
             for alg in ("ML-DSA-44", "Falcon-512", "MAYO-1")}
    ok = set(sizes.values()) == {70}
    return ok, ", ".join("%s %d B" % kv for kv in sizes.items())


@case("a record built for one algorithm is not promoted under another")
def wrong_algorithm():
    ident = enr.HermesIdentity("ML-DSA-44")
    wire_id = enr.HermesIdentity.parse_node_id(ident.build())
    other = oqs.Signature("ML-DSA-65")
    other_pk = other.generate_keypair()
    refused = not promote_locally(wire_id, "ML-DSA-65", other_pk, other)
    return refused, "substituted algorithm refused %s" % refused


@case("a different key under the right algorithm is refused")
def wrong_key():
    ident = enr.HermesIdentity("ML-DSA-44")
    wire_id = enr.HermesIdentity.parse_node_id(ident.build())
    other = oqs.Signature("ML-DSA-44")
    other_pk = other.generate_keypair()
    refused = not promote_locally(wire_id, "ML-DSA-44", other_pk, other)
    return refused, "substituted key refused %s" % refused


@case("the retired bare public-key construction is refused")
def stale_construction():
    alg = "ML-DSA-44"
    ident = enr.HermesIdentity(alg)
    stale_id = enr.keccak256(ident.pk)
    canonical = commitment(alg, ident.pk)
    refused = not promote_locally(stale_id, alg, ident.pk, ident.signer)
    return refused and stale_id != canonical, \
        "old and new identifiers differ %s, old refused %s" % (
            stale_id != canonical, refused)


def main():
    passed = 0
    for name, fn in CASES:
        try:
            ok, detail = fn()
        except Exception as exc:
            ok, detail = False, "raised %s: %s" % (type(exc).__name__, exc)
        passed += bool(ok)
        print("  %-58s %s   %s" % (name, "pass" if ok else "FAIL", detail))
    print("\n%d of %d commitment checks pass" % (passed, len(CASES)))
    return 0 if passed == len(CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
