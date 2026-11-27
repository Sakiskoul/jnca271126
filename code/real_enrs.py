import base64
import csv
import os

from cryptography.hazmat.primitives.asymmetric import ec, utils as au
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

import enr
import rlp_codec as rlp

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")


V5_BOOTNODES = """
enr:-KG4QMOEswP62yzDjSwWS4YEjtTZ5PO6r65CPqYBkgTTkrpaedQ8uEUo1uMALtJIvb2w_WWEVmg5yt1UAuK1ftxUU7QDhGV0aDKQu6TalgMAAAD__________4JpZIJ2NIJpcIQEnfA2iXNlY3AyNTZrMaEDfol8oLr6XJ7FsdAYE7lpJhKMls4G_v6qQOGKJUWGb_uDdGNwgiMog3VkcIIjKA
enr:-KG4QF4B5WrlFcRhUU6dZETwY5ZzAXnA0vGC__L1Kdw602nDZwXSTs5RFXFIFUnbQJmhNGVU6OIX7KVrCSTODsz1tK4DhGV0aDKQu6TalgMAAAD__________4JpZIJ2NIJpcIQExNYEiXNlY3AyNTZrMaECQmM9vp7KhaXhI-nqL_R0ovULLCFSFTa9CPPSdb1zPX6DdGNwgiMog3VkcIIjKA
enr:-Ku4QImhMc1z8yCiNJ1TyUxdcfNucje3BGwEHzodEZUan8PherEo4sF7pPHPSIB1NNuSg5fZy7qFsjmUKs2ea1Whi0EBh2F0dG5ldHOIAAAAAAAAAACEZXRoMpD1pf1CAAAAAP__________gmlkgnY0gmlwhBLf22SJc2VjcDI1NmsxoQOVphkDqal4QzPMksc5wnpuC3gvSC8AfbFOnZY_On34wIN1ZHCCIyg
enr:-Ku4QP2xDnEtUXIjzJ_DhlCRN9SN99RYQPJL92TMlSv7U5C1YnYLjwOQHgZIUXw6c-BvRg2Yc2QsZxxoS_pPRVe0yK8Bh2F0dG5ldHOIAAAAAAAAAACEZXRoMpD1pf1CAAAAAP__________gmlkgnY0gmlwhBLf22SJc2VjcDI1NmsxoQMeFF5GrS7UZpAH2Ly84aLK-TyvH-dRo0JM1i8yygH50YN1ZHCCJxA
enr:-Ku4QPp9z1W4tAO8Ber_NQierYaOStqhDqQdOPY3bB3jDgkjcbk6YrEnVYIiCBbTxuar3CzS528d2iE7TdJsrL-dEKoBh2F0dG5ldHOIAAAAAAAAAACEZXRoMpD1pf1CAAAAAP__________gmlkgnY0gmlwhBLf22SJc2VjcDI1NmsxoQMw5fqqkw2hHC4F5HZZDPsNmPdB1Gi8JPQK7pRc9XHh-oN1ZHCCKvg
enr:-Le4QPUXJS2BTORXxyx2Ia-9ae4YqA_JWX3ssj4E_J-3z1A-HmFGrU8BpvpqhNabayXeOZ2Nq_sbeDgtzMJpLLnXFgAChGV0aDKQtTA_KgEAAAAAIgEAAAAAAIJpZIJ2NIJpcISsaa0Zg2lwNpAkAIkHAAAAAPA8kv_-awoTiXNlY3AyNTZrMaEDHAD2JKYevx89W0CcFJFiskdcEzkH_Wdv9iW42qLK79ODdWRwgiMohHVkcDaCI4I
enr:-Le4QLHZDSvkLfqgEo8IWGG96h6mxwe_PsggC20CL3neLBjfXLGAQFOPSltZ7oP6ol54OvaNqO02Rnvb8YmDR274uq8ChGV0aDKQtTA_KgEAAAAAIgEAAAAAAIJpZIJ2NIJpcISLosQxg2lwNpAqAX4AAAAAAPA8kv_-ax65iXNlY3AyNTZrMaEDBJj7_dLFACaxBfaI8KZTh_SSJUjhyAyfshimvSqo22WDdWRwgiMohHVkcDaCI4I
enr:-Le4QH6LQrusDbAHPjU_HcKOuMeXfdEB5NJyXgHWFadfHgiySqeDyusQMvfphdYWOzuSZO9Uq2AMRJR5O4ip7OvVma8BhGV0aDKQtTA_KgEAAAAAIgEAAAAAAIJpZIJ2NIJpcISLY9ncg2lwNpAkAh8AgQIBAAAAAAAAAAmXiXNlY3AyNTZrMaECDYCZTZEksF-kmgPholqgVt8IXr-8L7Nu7YrZ7HUpgxmDdWRwgiMohHVkcDaCI4I
enr:-Le4QIqLuWybHNONr933Lk0dcMmAB5WgvGKRyDihy1wHDIVlNuuztX62W51voT4I8qD34GcTEOTmag1bcdZ_8aaT4NUBhGV0aDKQtTA_KgEAAAAAIgEAAAAAAIJpZIJ2NIJpcISLY04ng2lwNpAkAh8AgAIBAAAAAAAAAA-fiXNlY3AyNTZrMaEDscnRV6n1m-D9ID5UsURk0jsoKNXt1TIrj8uKOGW6iluDdWRwgiMohHVkcDaCI4I
enr:-Ku4QHqVeJ8PPICcWk1vSn_XcSkjOkNiTg6Fmii5j6vUQgvzMc9L1goFnLKgXqBJspJjIsB91LTOleFmyWWrFVATGngBh2F0dG5ldHOIAAAAAAAAAACEZXRoMpC1MD8qAAAAAP__________gmlkgnY0gmlwhAMRHkWJc2VjcDI1NmsxoQKLVXFOhp2uX6jeT0DvvDpPcU8FWMjQdR4wMuORMhpX24N1ZHCCIyg
enr:-Ku4QG-2_Md3sZIAUebGYT6g0SMskIml77l6yR-M_JXc-UdNHCmHQeOiMLbylPejyJsdAPsTHJyjJB2sYGDLe0dn8uYBh2F0dG5ldHOIAAAAAAAAAACEZXRoMpC1MD8qAAAAAP__________gmlkgnY0gmlwhBLY-NyJc2VjcDI1NmsxoQORcM6e19T1T9gi7jxEZjk_sjVLGFscUNqAY9obgZaxbIN1ZHCCIyg
enr:-Ku4QPn5eVhcoF1opaFEvg1b6JNFD2rqVkHQ8HApOKK61OIcIXD127bKWgAtbwI7pnxx6cDyk_nI88TrZKQaGMZj0q0Bh2F0dG5ldHOIAAAAAAAAAACEZXRoMpC1MD8qAAAAAP__________gmlkgnY0gmlwhDayLMaJc2VjcDI1NmsxoQK2sBOLGcUb4AwuYzFuAVCaNHA-dy24UuEKkeFNgCVCsIN1ZHCCIyg
enr:-Ku4QEWzdnVtXc2Q0ZVigfCGggOVB2Vc1ZCPEc6j21NIFLODSJbvNaef1g4PxhPwl_3kax86YPheFUSLXPRs98vvYsoBh2F0dG5ldHOIAAAAAAAAAACEZXRoMpC1MD8qAAAAAP__________gmlkgnY0gmlwhDZBrP2Jc2VjcDI1NmsxoQM6jr8Rb1ktLEsVcKAPa08wCsKUmvoQ8khiOl_SLozf9IN1ZHCCIyg
enr:-LK4QA8FfhaAjlb_BXsXxSfiysR7R52Nhi9JBt4F8SPssu8hdE1BXQQEtVDC3qStCW60LSO7hEsVHv5zm8_6Vnjhcn0Bh2F0dG5ldHOIAAAAAAAAAACEZXRoMpC1MD8qAAAAAP__________gmlkgnY0gmlwhAN4aBKJc2VjcDI1NmsxoQJerDhsJ-KxZ8sHySMOCmTO6sHM3iCFQ6VMvLTe948MyYN0Y3CCI4yDdWRwgiOM
enr:-LK4QKWrXTpV9T78hNG6s8AM6IO4XH9kFT91uZtFg1GcsJ6dKovDOr1jtAAFPnS2lvNltkOGA9k29BUN7lFh_sjuc9QBh2F0dG5ldHOIAAAAAAAAAACEZXRoMpC1MD8qAAAAAP__________gmlkgnY0gmlwhANAdd-Jc2VjcDI1NmsxoQLQa6ai7y9PMN5hpLe5HmiJSlYzMuzP7ZhwRiwHvqNXdoN0Y3CCI4yDdWRwgiOM
"""


def b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def verify_v4(pk_compressed: bytes, digest: bytes, signature: bytes) -> bool:
    pub = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256K1(), pk_compressed)
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    try:
        pub.verify(au.encode_dss_signature(r, s), digest,
                   ec.ECDSA(au.Prehashed(hashes.SHA256())))
        return True
    except InvalidSignature:
        return False


def parse(text: str):
    assert text.startswith("enr:"), text[:8]
    raw = b64url_decode(text[4:])
    items = rlp.decode(raw)
    signature, rest = items[0], items[1:]
    seq = rlp.from_bytes_be(rest[0])
    pairs = {rest[i]: rest[i + 1] for i in range(1, len(rest), 2)}
    return raw, signature, seq, pairs


def main():
    os.makedirs(RESULTS, exist_ok=True)
    records = [t.strip() for t in V5_BOOTNODES.split() if t.strip()]
    rows = []
    for i, text in enumerate(records):
        raw, signature, seq, pairs = parse(text)


        rebuilt = rlp.encode([signature, rlp.to_bytes_be(seq)]
                             + [x for k in sorted(pairs)
                                for x in (k, pairs[k])])
        roundtrip = rebuilt == raw

        digest = enr.keccak256(
            rlp.encode([rlp.to_bytes_be(seq)]
                       + [x for k in sorted(pairs) for x in (k, pairs[k])]))
        pk = pairs.get(b"secp256k1", b"")
        ok = verify_v4(pk, digest, signature) if pk else False
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pk)
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat)
        uncompressed = pub.public_bytes(Encoding.X962,
                                        PublicFormat.UncompressedPoint)
        node_id = enr.keccak256(uncompressed[1:])

        rows.append({
            "index": i,
            "record_bytes": len(raw),
            "text_chars": len(text),
            "seq": seq,
            "fields": "|".join(sorted(k.decode(errors="replace")
                                      for k in pairs)),
            "n_fields": len(pairs),
            "roundtrip_ok": int(roundtrip),
            "signature_ok": int(ok),
            "node_id_prefix": node_id.hex()[:16],
        })


    for text, row in zip(records, rows):
        _, _, seq, pairs = parse(text)
        stripped = {k: v for k, v in pairs.items() if k != b"secp256k1"}
        stripped[b"pqalg"] = b"ML-DSA-44"
        lo, hi = 0, 4096
        while lo < hi:
            mid = (lo + hi + 1) // 2
            trial = dict(stripped)
            trial[b"pqpk"] = b"\x00" * (mid // 2)
            cand = enr.Record(seq, trial, b"\x00" * (mid - mid // 2))
            if cand.size() <= enr.MAX_RECORD_SIZE:
                lo = mid
            else:
                hi = mid - 1
        row["pq_budget_bytes"] = lo

    with open(os.path.join(RESULTS, "real_enrs.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    sizes = [r["record_bytes"] for r in rows]
    print(f"{len(rows)} mainnet discovery bootstrap records")
    print(f"  encoded size   min {min(sizes)} median "
          f"{sorted(sizes)[len(sizes)//2]} max {max(sizes)} B, cap "
          f"{enr.MAX_RECORD_SIZE}")
    print(f"  round trip     {sum(r['roundtrip_ok'] for r in rows)}/{len(rows)}")
    print(f"  signature      {sum(r['signature_ok'] for r in rows)}/{len(rows)}")
    print(f"  headroom       {enr.MAX_RECORD_SIZE - max(sizes)} B below the cap "
          f"at the largest record")
    budgets = [r["pq_budget_bytes"] for r in rows]
    print(f"  pq budget      min {min(budgets)} median "
          f"{sorted(budgets)[len(budgets)//2]} max {max(budgets)} B "
          f"(SQIsign-I needs 213)")
    print(f"  fits SQIsign   {sum(1 for b in budgets if b >= 213)}/{len(budgets)}")
    seqs = [r["seq"] for r in rows]
    print(f"  sequence numbers {min(seqs)} to {max(seqs)}")
    fieldsets = {}
    for r in rows:
        fieldsets[r["fields"]] = fieldsets.get(r["fields"], 0) + 1
    for fs, n in sorted(fieldsets.items(), key=lambda x: -x[1]):
        print(f"    {n:>2}x {fs}")


if __name__ == "__main__":
    main()
