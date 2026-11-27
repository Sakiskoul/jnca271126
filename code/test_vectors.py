import json
import os

import oqs

from hermes_session import (KEM, channel_binding, commitment, encode_hint, frame,
                            pack_fields, sha3_256, transcript, verify_promotion)
from hermes_net import HELLO1, PROOF1

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results",
                    "test_vectors.json")
H = bytes.fromhex


def check_encoding(v):
    c = v["commitment"]
    assert commitment(c["alg"], H(c["pk"])).hex() == c["id"]
    h = v["hint"]
    assert encode_hint(H(h["id"]), h["endpoint"], h["seq"]).hex() == h["encoded"]
    b = v["binding"]
    assert channel_binding(H(b["ss"]), H(b["ct"]), H(b["ek"])).hex() == b["cb"]
    t = v["transcript"]
    got = transcript(H(t["initiator_id"]), H(t["responder_id"]), H(t["challenge"]),
                     H(t["hint"]), t["alg"], H(t["ct"]), H(t["cb"]))
    assert got.hex() == t["bytes"] and len(got) == t["length"]
    assert sha3_256(got).hex() == t["prehash"]
    f = v["frame"]
    hello = frame(HELLO1, pack_fields(H(t["initiator_id"]), H(t["challenge"]),
                                      H(t["hint"]), H(b["ek"])))
    assert len(hello) == f["length"] and hello[:5].hex() == f["header"]
    return 5


def check_session(s):
    pk = H(s["pk"])
    assert commitment(s["alg"], pk).hex() == s["id"]
    kem = oqs.KeyEncapsulation(KEM, secret_key=H(s["dk"]))
    ss = kem.decap_secret(H(s["ct"]))
    assert ss.hex() == s["ss"]
    cb = channel_binding(ss, H(s["ct"]), H(s["ek"]))
    assert cb.hex() == s["cb"]
    t = transcript(H(s["initiator_id"]), H(s["id"]), H(s["challenge"]), H(s["hint"]),
                   s["alg"], H(s["ct"]), cb)
    assert sha3_256(t).hex() == s["transcript_prehash"]
    assert verify_promotion(H(s["id"]), s["alg"], pk, H(s["initiator_id"]),
                            H(s["challenge"]), H(s["hint"]), H(s["ct"]), cb, H(s["proof"]))

    bad_cb = bytes([cb[0] ^ 1]) + cb[1:]
    assert not verify_promotion(H(s["id"]), s["alg"], pk, H(s["initiator_id"]),
                                H(s["challenge"]), H(s["hint"]), H(s["ct"]), bad_cb,
                                H(s["proof"]))
    hello = frame(HELLO1, pack_fields(H(s["initiator_id"]), H(s["challenge"]),
                                      H(s["hint"]), H(s["ek"])))
    reply = frame(PROOF1, pack_fields(s["alg"].encode(), pk, H(s["ct"]), H(s["proof"])))
    assert len(hello) == s["hello_bytes"] and len(reply) == s["proof_bytes"]
    return 6


def main():
    v = json.load(open(PATH))
    n = check_encoding(v["encoding"]) + check_session(v["session"])
    print("%d of %d test-vector checks pass" % (n, n))


if __name__ == "__main__":
    main()
