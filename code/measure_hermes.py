import csv
import os
import statistics
import time

import oqs

import enr
from hermes_session import KEM
from measure_records import (PACKET_OVERHEAD, FINDNODE_DATAGRAM,
                             amplification)
import measure_records as mr

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")
PAYLOAD = enr.MAX_PACKET_SIZE - PACKET_OVERHEAD
REPS = 100
WARMUP = 10

SCHEMES = ["ML-DSA-44", "ML-DSA-65", "Falcon-512",
           "SPHINCS+-SHA2-128s-simple", "MAYO-1"]


def wire_row(label, size, sig_bytes=None):
    per_dg = mr.records_per_datagram(size)
    return {
        "variant": label,
        "record_bytes": size,
        "records_per_datagram": per_dg,
        "datagrams_for_k16": (16 + per_dg - 1) // per_dg if per_dg else 32,
        "amplification_k16": amplification(size),
        "session_pk_bytes": "",
        "session_proof_bytes": sig_bytes if sig_bytes is not None else "",
        "promote_ms_median": "",
        "promote_ms_p95": "",
    }


IP, PORT, SEQ = "203.0.113.7", 30303, 1


def make_exchange(algorithm):
    from hermes_session import (Responder, channel_binding, encode_hint,
                                transcript, sha3_256, verify_promotion)

    responder = Responder(algorithm, endpoint="%s:%d" % (IP, PORT), seq=SEQ)
    ident = enr.HermesIdentity(algorithm, signer=responder._signer,
                               pk=responder.pk)
    record = enr.Record.decode(ident.build(ip=IP, udp=PORT, tcp=PORT,
                                           seq=SEQ).encode())
    wire_id, wire_ep, wire_seq = enr.HermesIdentity.parse_hint(record)
    hint = encode_hint(wire_id, wire_ep, wire_seq)
    initiator = b"\x02" * 32

    def one_promotion():
        challenge = os.urandom(32)
        with oqs.KeyEncapsulation(KEM) as initiator_kem:
            ek = initiator_kem.generate_keypair()

            with oqs.KeyEncapsulation(KEM) as responder_kem:
                ct, ss_responder = responder_kem.encap_secret(ek)
            cb_responder = channel_binding(ss_responder, ct, ek)
            proof = responder.authorise_and_prove(initiator, challenge, hint,
                                                  ct, cb_responder)

            ss_initiator = initiator_kem.decap_secret(ct)
        cb_initiator = channel_binding(ss_initiator, ct, ek)
        ok = verify_promotion(wire_id, algorithm, responder.pk, initiator,
                              challenge, hint, ct, cb_initiator, proof)
        return ok, ss_initiator == ss_responder, cb_initiator == cb_responder

    return one_promotion, record


def hermes_row(algorithm):
    one_promotion, record = make_exchange(algorithm)
    ident = enr.HermesIdentity(algorithm)
    size = record.size()
    detail = ident.signer.details

    for _ in range(WARMUP):
        ok, same_secret, same_binding = one_promotion()
        assert ok and same_secret and same_binding, algorithm

    samples = []
    for _ in range(REPS):
        t0 = time.perf_counter()
        ok, same_secret, same_binding = one_promotion()
        samples.append((time.perf_counter() - t0) * 1e3)
        assert ok and same_secret and same_binding, algorithm
    samples.sort()

    row = wire_row(f"HERMES-PQ [{algorithm}]", size)
    row["session_pk_bytes"] = detail["length_public_key"]
    row["session_proof_bytes"] = detail["length_signature"]
    row["promote_ms_median"] = round(statistics.median(samples), 3)
    row["promote_ms_p95"] = round(samples[int(0.95 * len(samples))], 3)
    return row


def main():
    os.makedirs(RESULTS, exist_ok=True)
    rows = []

    v4 = enr.V4Identity().build()
    rows.append(wire_row("secp256k1 v4 (deployed)", v4.size(), 64))
    for alg in ("SNOVA_24_5_4", "ML-DSA-44"):
        rows.append(wire_row(f"inline PQ record [{alg}]",
                             enr.PQIdentity(alg).build().size()))

    for alg in SCHEMES:
        rows.append(hermes_row(alg))

    with open(os.path.join(RESULTS, "hermes_cost.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print(f"{'variant':<34}{'rec B':>7}{'/dgram':>8}{'dgrams k16':>12}"
          f"{'amp':>8}{'promote ms':>12}")
    for r in rows:
        amp = r["amplification_k16"]
        print(f"{r['variant']:<34}{r['record_bytes']:>7}"
              f"{r['records_per_datagram']:>8}{r['datagrams_for_k16']:>12}"
              f"{'n/a' if amp is None else amp:>8}"
              f"{str(r['promote_ms_median']):>12}")


if __name__ == "__main__":
    main()
