import argparse
import csv
import json
import os
import statistics
import time

import oqs

import enr
import nodes_message as nm
import rlp_codec as rlp
import record_budget as rb

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")


MASKING_IV = 16
STATIC_HEADER = 6 + 2 + 1 + 12 + 2
AUTHDATA_ORDINARY = 32
GCM_TAG = 16
PACKET_OVERHEAD = MASKING_IV + STATIC_HEADER + AUTHDATA_ORDINARY + GCM_TAG
def findnode_datagram() -> int:
    import rlp_codec as rlp
    request_id = b"\x8b\x3a\x9f\xd1\x00\x11\x22\x33"
    body = rlp.encode([request_id, [rlp.to_bytes_be(d) for d in (253, 254, 255)]])
    return PACKET_OVERHEAD + 1 + len(body)


FINDNODE_DATAGRAM = findnode_datagram()
PAYLOAD = enr.MAX_PACKET_SIZE - PACKET_OVERHEAD

def amplification(size: int, k: int = 16):
    total, _ = nm.response_bytes(size, k, PAYLOAD, PACKET_OVERHEAD)
    if total is None:
        return None
    return round(total / FINDNODE_DATAGRAM, 1)


def records_per_datagram(size: int) -> int:
    return nm.capacity(size, PAYLOAD)


TIMED = [
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "Falcon-512", "Falcon-1024",
    "SPHINCS+-SHA2-128s-simple", "SPHINCS+-SHA2-128f-simple",
    "MAYO-1", "MAYO-2",
    "SNOVA_24_5_4", "SNOVA_25_8_3",
    "OV-Is", "OV-Ip",
    "cross-rsdp-128-small", "cross-rsdp-128-fast",
]

VERIFY_REPS = 200
WARMUP = 20

def exact_budget() -> dict:
    lo = rb.balanced_reference_budget()
    bare_pairs = enr.base_pairs("203.0.113.7", 30303, 30303, b"v4")
    classical_pairs = dict(bare_pairs)
    classical_pairs[b"secp256k1"] = b"\x00" * 33
    classical = enr.Record(1, classical_pairs, b"\x00" * 64)
    return {
        "max_record_size": enr.MAX_RECORD_SIZE,
        "max_packet_size": enr.MAX_PACKET_SIZE,
        "classical_record_bytes": classical.size(),
        "endpoint_only_record_bytes": enr.Record(1, bare_pairs, b"").size(),
        "pq_crypto_budget_bytes": lo,
        "pq_crypto_budget_scope": "balanced reference ray only, not universal",
        "pq_reference_profile": rb.result_metadata()["reference_profile"],
        "pq_reference_exact_max_crypto_bytes": rb.exact_max_crypto_bytes(),
        "pq_fixed_layout_crypto_upper_bound_bytes": rb.conservative_crypto_bound(),
        "pq_fixed_layout_bound_scope": rb.result_metadata()[
            "conservative_bound_scope"],
        "pq_exact_feasibility": "encoded record length <= max_record_size",
    }


def record_row(algorithm: str, budget: int) -> dict:
    ident = enr.PQIdentity(algorithm)
    rec = ident.build()
    detail = ident.signer.details
    size = rec.size()
    payload = enr.MAX_PACKET_SIZE - PACKET_OVERHEAD
    per_packet = records_per_datagram(size)
    sig = len(rec.signature)
    sig_max = detail["length_signature"]
    pk = detail["length_public_key"]
    profile = rb.RecordProfile(algorithm=algorithm.encode())
    assert rb.record_size(rec.pairs[b"pqpk"], rec.signature, profile) == size
    return {
        "scheme": algorithm,
        "nist_level": detail["claimed_nist_level"],
        "pk_bytes": pk,
        "sig_bytes": sig,
        "sig_bytes_max": sig_max,
        "sig_variable": int(sig != sig_max),
        "crypto_bytes": pk + sig,
        "record_bytes": size,
        "fits_300": int(size <= enr.MAX_RECORD_SIZE),
        "overflow_factor": round(size / enr.MAX_RECORD_SIZE, 2),


        "budget_deficit": pk + sig - budget,
        "balanced_reference_crypto_bytes": budget,
        "encoded_excess_bytes": max(0, size - enr.MAX_RECORD_SIZE),
        "fixed_payload_bytes": rb.fixed_payload_size(profile),
        "records_per_datagram": per_packet,
        "datagrams_per_record": max(1, -(-size // payload)),
        "amplification_16": amplification(size),
    }

def verify_cost(algorithm: str) -> dict:
    ident = enr.PQIdentity(algorithm)
    rec = ident.build()
    digest = enr._content_hash(rec.seq, rec.pairs)
    sig, pk = rec.signature, ident.pk
    with oqs.Signature(algorithm) as ver:
        for _ in range(WARMUP):
            ver.verify(digest, sig, pk)
        samples = []
        for _ in range(VERIFY_REPS):
            t0 = time.perf_counter()
            ok = ver.verify(digest, sig, pk)
            samples.append((time.perf_counter() - t0) * 1e6)
            assert ok, algorithm
    samples.sort()
    return {
        "scheme": algorithm,
        "verify_us_median": round(statistics.median(samples), 2),
        "verify_us_p95": round(samples[int(0.95 * len(samples))], 2),
        "verify_per_sec": round(1e6 / statistics.median(samples)),
        "reps": VERIFY_REPS,
    }


def classical_verify_cost() -> dict:
    from cryptography.hazmat.primitives.asymmetric import ec, utils as au
    from cryptography.hazmat.primitives import hashes

    v4 = enr.V4Identity()
    rec = v4.build()
    digest = enr._content_hash(rec.seq, rec.pairs)
    r = int.from_bytes(rec.signature[:32], "big")
    s = int.from_bytes(rec.signature[32:], "big")
    der = au.encode_dss_signature(r, s)
    pub = v4.sk.public_key()
    algo = ec.ECDSA(au.Prehashed(hashes.SHA256()))

    for _ in range(WARMUP):
        pub.verify(der, digest, algo)
    samples = []
    for _ in range(VERIFY_REPS):
        t0 = time.perf_counter()
        pub.verify(der, digest, algo)
        samples.append((time.perf_counter() - t0) * 1e6)
    samples.sort()
    return {
        "scheme": "secp256k1-ecdsa (v4)",
        "verify_us_median": round(statistics.median(samples), 2),
        "verify_us_p95": round(samples[int(0.95 * len(samples))], 2),
        "verify_per_sec": round(1e6 / statistics.median(samples)),
        "reps": VERIFY_REPS,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--budget-only", action="store_true", help=(
        "refresh exact encoding metadata/frontier without crypto key generation "
        "or replacement of archived corpus/timing measurements"))
    args = parser.parse_args()
    os.makedirs(RESULTS, exist_ok=True)
    budget = exact_budget()
    rb.write_results(RESULTS)
    with open(os.path.join(RESULTS, "budget.json"), "w") as f:
        json.dump(budget, f, indent=2)
    print(json.dumps(budget, indent=2))
    if args.budget_only:
        return
    rows = []
    for alg in oqs.get_enabled_sig_mechanisms():
        try:
            rows.append(record_row(alg, budget["pq_crypto_budget_bytes"]))
        except Exception as exc:
            print(f"  skipped {alg}: {exc}")
    rows.sort(key=lambda r: r["record_bytes"])
    with open(os.path.join(RESULTS, "record_sizes.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    fitting = [r for r in rows if r["fits_300"]]
    print(f"\n{len(rows)} mechanisms, {len(fitting)} fit the 300-byte cap")
    print(f"smallest record: {rows[0]['scheme']} at {rows[0]['record_bytes']} B "
          f"({rows[0]['overflow_factor']}x the cap)")

    timed = [classical_verify_cost()]
    for alg in TIMED:
        try:
            timed.append(verify_cost(alg))
        except Exception as exc:
            print(f"  timing skipped {alg}: {exc}")
    with open(os.path.join(RESULTS, "verify_cost.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(timed[0].keys()))
        w.writeheader()
        w.writerows(timed)
    print("\nverification cost")
    for r in timed:
        print(f"  {r['scheme']:<28}{r['verify_us_median']:>9} us"
              f"{r['verify_per_sec']:>10}/s")


if __name__ == "__main__":
    main()
