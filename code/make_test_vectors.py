import json
import os
import sys

import oqs

from hermes_session import (KEM, channel_binding, commitment, encode_hint, frame,
                            pack_fields, sha3_256, transcript)
from hermes_net import HELLO1, PROOF1

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results",
                   "test_vectors.json")


def encoding_vectors():
    v = {}
    alg = "ML-DSA-44"
    pk = bytes(range(32))
    node_id = commitment(alg, pk)
    v["commitment"] = dict(alg=alg, pk=pk.hex(), id=node_id.hex())
    endpoint, seq = "203.0.113.7:30303", 42
    hint = encode_hint(node_id, endpoint, seq)
    v["hint"] = dict(id=node_id.hex(), endpoint=endpoint, seq=seq, encoded=hint.hex())
    ss = bytes(range(32))
    ct = bytes([0xC1]) * 8
    ek = bytes([0xE1]) * 8
    cb = channel_binding(ss, ct, ek)
    v["binding"] = dict(ss=ss.hex(), ct=ct.hex(), ek=ek.hex(), cb=cb.hex())
    initiator = bytes([0x11]) * 32
    challenge = bytes([0x22]) * 32
    t = transcript(initiator, node_id, challenge, hint, alg, ct, cb)
    v["transcript"] = dict(initiator_id=initiator.hex(), responder_id=node_id.hex(),
                           challenge=challenge.hex(), hint=hint.hex(), alg=alg,
                           ct=ct.hex(), cb=cb.hex(), length=len(t), bytes=t.hex(),
                           prehash=sha3_256(t).hex())
    hello = frame(HELLO1, pack_fields(initiator, challenge, hint, ek))
    v["frame"] = dict(kind=HELLO1, length=len(hello), header=hello[:5].hex(),
                      first_field_prefix=hello[5:9].hex())
    return v


def session_vector():
    sig = oqs.Signature("ML-DSA-44")
    pk = sig.generate_keypair()
    sk = sig.export_secret_key()
    node_id = commitment("ML-DSA-44", pk)
    kem_i = oqs.KeyEncapsulation(KEM)
    ek = kem_i.generate_keypair()
    dk = kem_i.export_secret_key()
    with oqs.KeyEncapsulation(KEM) as kem_r:
        ct, ss = kem_r.encap_secret(ek)
    assert kem_i.decap_secret(ct) == ss
    cb = channel_binding(ss, ct, ek)
    initiator = bytes([0x11]) * 32
    challenge = bytes([0x22]) * 32
    hint = encode_hint(node_id, "203.0.113.7:30303", 42)
    t = transcript(initiator, node_id, challenge, hint, "ML-DSA-44", ct, cb)
    proof = sig.sign(sha3_256(t))
    hello = frame(HELLO1, pack_fields(initiator, challenge, hint, ek))
    reply = frame(PROOF1, pack_fields(b"ML-DSA-44", pk, ct, proof))
    return dict(alg="ML-DSA-44", kem=KEM, pk=pk.hex(), sk=sk.hex(), id=node_id.hex(),
                ek=ek.hex(), dk=dk.hex(), ct=ct.hex(), ss=ss.hex(), cb=cb.hex(),
                initiator_id=initiator.hex(), challenge=challenge.hex(), hint=hint.hex(),
                transcript_prehash=sha3_256(t).hex(), proof=proof.hex(),
                hello_bytes=len(hello), proof_bytes=len(reply))


def main():
    if os.path.exists(OUT) and "--force" not in sys.argv:
        stored = json.load(open(OUT))
        stored["encoding"] = encoding_vectors()
        json.dump(stored, open(OUT, "w"), indent=1)
        print("kept the stored session vector, refreshed the encoding vectors")
        return
    json.dump(dict(encoding=encoding_vectors(), session=session_vector()),
              open(OUT, "w"), indent=1)
    print("wrote %s" % OUT)


if __name__ == "__main__":
    main()
