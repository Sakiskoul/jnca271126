import argparse
import csv
from dataclasses import asdict, dataclass, replace
import ipaddress
import json
import os

import rlp_codec as rlp

MAX_RECORD_SIZE = 300


@dataclass(frozen=True)
class RecordProfile:
    ip: str = "203.0.113.7"
    udp: int = 30303
    tcp: int = 30303
    seq: int = 1
    scheme: bytes = b"pq1"
    algorithm: bytes = b"ML-DSA-44"

    def __post_init__(self):
        ipaddress.IPv4Address(self.ip)
        if not (0 <= self.seq < 2 ** 64):
            raise ValueError("sequence number must fit the EIP-778 uint64 field")
        if not (0 <= self.udp <= 65535 and 0 <= self.tcp <= 65535):
            raise ValueError("ports must be uint16 values")
        if not isinstance(self.scheme, bytes) or not self.scheme:
            raise ValueError("a nonempty byte-string scheme identifier is required")
        if not isinstance(self.algorithm, bytes) or not self.algorithm:
            raise ValueError("a nonempty byte-string algorithm identifier is required")


REFERENCE_PROFILE = RecordProfile()


def _length_prefix_size(length):
    if length < 0:
        raise ValueError("negative item length")
    return 1 if length < 56 else 1 + (length.bit_length() + 7) // 8


def string_size_from_length(length, first_byte=0):
    if not isinstance(length, int) or length < 0:
        raise ValueError("length must be a nonnegative integer")
    if not isinstance(first_byte, int) or not 0 <= first_byte <= 255:
        raise ValueError("first_byte must be in 0..255")
    return 1 if length == 1 and first_byte < 128 else \
        length + _length_prefix_size(length)


def string_size(value):
    return string_size_from_length(len(value), value[0] if value else 0)

def list_size(payload_size):
    return payload_size + _length_prefix_size(payload_size)


def fixed_items(profile=REFERENCE_PROFILE):
    pairs = {
        b"id": profile.scheme,
        b"ip": ipaddress.IPv4Address(profile.ip).packed,
        b"pqalg": profile.algorithm,
        b"tcp": rlp.to_bytes_be(profile.tcp),
        b"udp": rlp.to_bytes_be(profile.udp),
    }
    items = [rlp.to_bytes_be(profile.seq)]
    for key in sorted(tuple(pairs) + (b"pqpk",)):
        items.append(key)
        if key != b"pqpk":
            items.append(pairs[key])
    return items


def fixed_payload_size(profile=REFERENCE_PROFILE):
    return sum(string_size(value) for value in fixed_items(profile))


def record_size_from_lengths(pk_bytes, sig_bytes, profile=REFERENCE_PROFILE,
                             pk_first_byte=0, sig_first_byte=0):
    payload = fixed_payload_size(profile) + \
        string_size_from_length(pk_bytes, pk_first_byte) + \
        string_size_from_length(sig_bytes, sig_first_byte)
    return list_size(payload)


def record_size(public_key, signature, profile=REFERENCE_PROFILE):
    return record_size_from_lengths(
        len(public_key), len(signature), profile,
        public_key[0] if public_key else 0, signature[0] if signature else 0)


def fits_record(public_key, signature, profile=REFERENCE_PROFILE,
                cap=MAX_RECORD_SIZE):
    return record_size(public_key, signature, profile) <= cap

def max_signature_bytes(pk_bytes, profile=REFERENCE_PROFILE,
                        cap=MAX_RECORD_SIZE, pk_first_byte=0, sig_first_byte=0):
    def size(n):
        return record_size_from_lengths(pk_bytes, n, profile,
                                        pk_first_byte, sig_first_byte)
    if size(0) > cap:
        return None
    lo, hi = 0, cap
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if size(mid) <= cap:
            lo = mid
        else:
            hi = mid - 1
    return lo


def balanced_reference_budget(profile=REFERENCE_PROFILE, cap=MAX_RECORD_SIZE):
    lo, hi = 0, cap
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if record_size_from_lengths(mid // 2, mid - mid // 2, profile) <= cap:
            lo = mid
        else:
            hi = mid - 1
    return lo


def exact_max_crypto_bytes(profile=REFERENCE_PROFILE, cap=MAX_RECORD_SIZE):
    return max((pk + sig for pk in range(1, cap + 1)
                if (sig := max_signature_bytes(pk, profile, cap)) is not None
                and sig >= 1), default=None)


def conservative_crypto_bound():
    return 253


def frontier_rows(profiles=None):
    if profiles is None:
        profiles = (REFERENCE_PROFILE,
                    replace(REFERENCE_PROFILE, algorithm=b"a"),
                    replace(REFERENCE_PROFILE, algorithm=b"A" * 8),
                    replace(REFERENCE_PROFILE, algorithm=b"A" * 56))
    rows = []
    for profile in profiles:
        for pk in range(1, MAX_RECORD_SIZE + 1):
            sig = max_signature_bytes(pk, profile)
            if sig is None or sig < 1:
                continue
            size = record_size_from_lengths(pk, sig, profile)
            rows.append({
                "algorithm_hex": profile.algorithm.hex(),
                "algorithm_bytes": len(profile.algorithm),
                "pk_bytes": pk,
                "max_sig_bytes": sig,
                "crypto_bytes": pk + sig,
                "record_bytes": size,
                "next_sig_record_bytes": record_size_from_lengths(pk, sig + 1,
                                                                   profile),
                "pk_one_byte_value": 0 if pk == 1 else "not-applicable",
                "sig_one_byte_value": 0 if sig == 1 else "not-applicable",
            })
    return rows


def result_metadata():
    profile = asdict(REFERENCE_PROFILE)
    profile["scheme"] = profile["scheme"].decode("ascii")
    profile["algorithm"] = profile["algorithm"].decode("ascii")
    return {
        "max_record_size": MAX_RECORD_SIZE,
        "reference_profile": profile,
        "reference_fixed_payload_bytes": fixed_payload_size(),
        "balanced_reference_crypto_bytes": balanced_reference_budget(),
        "exact_reference_max_crypto_bytes": exact_max_crypto_bytes(),
        "conservative_fixed_layout_crypto_upper_bound_bytes":
            conservative_crypto_bound(),
        "conservative_bound_minimum_fixed_payload_bytes": 42,
        "conservative_bound_scope": (
            "Separable signature/pqpk strings, id=pq1, an IPv4 address, "
            "two-byte port values (30303 in the reference profile), "
            "uint64 sequence, nonempty pqalg. Other layouts or shorter port "
            "encodings are outside this bound."),
        "proof": (
            "For key+signature >=254, at least 42 fixed payload bytes and "
            "at least 2 string-prefix bytes give payload >=298. The list "
            "header then takes at least 3 bytes, so encoded size >=301."),
        "examples": [
            {"pk_bytes": pk, "sig_bytes": sig,
             "algorithm": alg.decode("ascii"),
             "record_bytes": record_size_from_lengths(
                 pk, sig, replace(REFERENCE_PROFILE, algorithm=alg))}
            for pk, sig, alg in ((121, 121, b"ML-DSA-44"),
                                 (32, 211, b"ML-DSA-44"),
                                 (1, 243, b"ML-DSA-44"),
                                 (1, 252, b"a"))
        ],
        "winternitz_n16_capacity_units": conservative_crypto_bound() // 16,
        "frontier_note": (
            "Each CSV row gives the maximal positive signature length for "
            "one positive public-key length and one algorithm identifier. "
            "All shorter positive signatures fit. Length-one strings use "
            "byte 0, and must be checked separately for bytes >=128."),
    }


def write_results(output_dir):
    os.makedirs(output_dir, exist_ok=True)
    rows = frontier_rows()
    with open(os.path.join(output_dir, "record_budget_frontier.csv"), "w",
              newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    metadata = result_metadata()
    metadata["frontier_rows"] = len(rows)
    with open(os.path.join(output_dir, "record_budget_frontier.json"), "w",
              encoding="utf-8") as handle:
        json.dump(metadata, handle, indent=2)
        handle.write("\n")
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", default=os.path.join(
        os.path.dirname(__file__), "..", "results"))
    args = parser.parse_args()
    print(json.dumps(write_results(args.output_dir), indent=2))


if __name__ == "__main__":
    main()
