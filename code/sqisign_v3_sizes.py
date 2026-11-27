import csv
import io
import os

import enr

RESULTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                       "results")


PARAMS = [
    ("2.0", "NIST-I", 65, 148, "built from source, the measured configuration"),
    ("3.0", "NIST-I", 83, 200, "specification of 1 September 2026, Table 1"),
    ("3.0", "NIST-III", 129, 306, "specification of 1 September 2026, Table 1"),
    ("3.0", "NIST-V", 169, 406, "specification of 1 September 2026, Table 1"),
]


def encoded(pk_len, sig_len):
    pairs = enr.base_pairs("203.0.113.7", 30303, 30303, b"pq1")
    pairs[b"pqpk"] = b"\x00" * pk_len
    pairs[b"pqalg"] = b"SQIsign-lvl1"
    return enr.Record(1, pairs, b"\x00" * sig_len).size()

def main():
    rows = []
    for version, level, pk, sig, source in PARAMS:
        size = encoded(pk, sig)
        rows.append({
            "version": version, "level": level,
            "pk_bytes": pk, "sig_bytes": sig, "crypto_bytes": pk + sig,
            "synthetic_record_bytes": size,
            "fits_300": int(size <= enr.MAX_RECORD_SIZE),
            "provenance": source,
        })
        print("SQIsign v%-3s %-8s pk %3d sig %3d  record %3d B  fits cap %s"
              % (version, level, pk, sig, size,
                 "yes" if size <= enr.MAX_RECORD_SIZE else "no"))

    os.makedirs(RESULTS, exist_ok=True)
    path = os.path.join(RESULTS, "sqisign_versions.csv")
    with io.open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("\nwritten to results/sqisign_versions.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
