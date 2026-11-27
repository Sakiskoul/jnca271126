import csv
import os

import enr
import rlp_codec as rlp
from real_enrs import V5_BOOTNODES, parse

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")


PARAMS = {
    "SQIsign-lvl1": (65, 148),
    "SQIsign-lvl3": (97, 224),
    "SQIsign-lvl5": (129, 292),
}


CLOCK_HZ = 2.803e9
BENCH_MCYCLES = {
    "SQIsign-lvl1": {"keypair": 606.077, "sign": 2902.454, "verify": 15.402},
}


def synthetic_record(pk_len: int, sig_len: int) -> int:
    pairs = enr.base_pairs("203.0.113.7", 30303, 30303, b"pq1")
    pairs[b"pqpk"] = b"\x00" * pk_len
    pairs[b"pqalg"] = b"SQIsign-lvl1"
    return enr.Record(1, pairs, b"\x00" * sig_len).size()


def production_records(pk_len: int, sig_len: int):
    out = []
    for text in [t.strip() for t in V5_BOOTNODES.split() if t.strip()]:
        _, _, seq, pairs = parse(text)
        new = {k: v for k, v in pairs.items() if k != b"secp256k1"}
        new[b"pqalg"] = b"SQIsign-lvl1"
        new[b"pqpk"] = b"\x00" * pk_len
        out.append(enr.Record(seq, new, b"\x00" * sig_len).size())
    return out

def main():
    os.makedirs(RESULTS, exist_ok=True)
    rows = []
    for name, (pk, sig) in PARAMS.items():
        synth = synthetic_record(pk, sig)
        prod = production_records(pk, sig)
        bench = BENCH_MCYCLES.get(name)
        rows.append({
            "scheme": name,
            "pk_bytes": pk,
            "sig_bytes": sig,
            "crypto_bytes": pk + sig,
            "synthetic_record_bytes": synth,
            "synthetic_fits": int(synth <= enr.MAX_RECORD_SIZE),
            "production_min": min(prod),
            "production_median": sorted(prod)[len(prod) // 2],
            "production_max": max(prod),
            "production_fits": sum(1 for x in prod if x <= enr.MAX_RECORD_SIZE),
            "production_total": len(prod),
            "verify_ms": round(bench["verify"] * 1e6 / CLOCK_HZ * 1e3, 3) if bench else "",
            "sign_ms": round(bench["sign"] * 1e6 / CLOCK_HZ * 1e3, 1) if bench else "",
            "keygen_ms": round(bench["keypair"] * 1e6 / CLOCK_HZ * 1e3, 1) if bench else "",
        })

    with open(os.path.join(RESULTS, "sqisign_record.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    for r in rows:
        print(f"{r['scheme']}: pk {r['pk_bytes']} sig {r['sig_bytes']} "
              f"-> synthetic record {r['synthetic_record_bytes']} B "
              f"({'fits' if r['synthetic_fits'] else 'over'}), "
              f"production {r['production_min']}-{r['production_max']} B, "
              f"fits {r['production_fits']}/{r['production_total']}")
        if r["verify_ms"]:
            print(f"    verify {r['verify_ms']} ms, sign {r['sign_ms']} ms, "
                  f"keygen {r['keygen_ms']} ms (reference build)")


if __name__ == "__main__":
    main()
