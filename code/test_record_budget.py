import argparse
import csv
from dataclasses import replace
import ipaddress
import os
import random

import record_budget as rb
import rlp_codec as rlp


def encoded_size(pk, sig, profile, native=False):
    pairs = {
        b"udp": rlp.to_bytes_be(profile.udp),
        b"pqpk": pk,
        b"ip": ipaddress.IPv4Address(profile.ip).packed,
        b"id": profile.scheme,
        b"tcp": rlp.to_bytes_be(profile.tcp),
        b"pqalg": profile.algorithm,
    }
    if native:
        import enr
        return enr.Record(profile.seq, pairs, sig).size()
    items = [sig, rlp.to_bytes_be(profile.seq)]
    for key, value in sorted(pairs.items()):
        items.extend((key, value))
    return len(rlp.encode(items))


def check_reference_examples():
    assert rb.balanced_reference_budget() == 242
    assert rb.record_size_from_lengths(121, 121) == 300
    assert rb.record_size_from_lengths(32, 211) == 300
    assert rb.record_size_from_lengths(32, 212) == 301
    assert rb.record_size_from_lengths(1, 243) == 300
    assert rb.record_size_from_lengths(1, 243, pk_first_byte=128) == 301
    assert rb.exact_max_crypto_bytes() == 244
    short = replace(rb.REFERENCE_PROFILE, algorithm=b"a")
    assert rb.record_size_from_lengths(1, 252, short) == 300
    assert rb.exact_max_crypto_bytes(short) == 253
    assert rb.fixed_payload_size() == 51
    assert rb.fixed_payload_size(short) == 42

    smaller_ports = replace(short, udp=0, tcp=0)
    assert rb.exact_max_crypto_bytes(smaller_ports) == 256
    print("reference cases: 242 balanced, 244 exact split maximum, 253 relaxed bound")

def check_rlp_thresholds():
    count = 0
    for length in (0, 1, 2, 54, 55, 56, 57, 127, 128, 254, 255, 256, 257,
                   65535, 65536):
        for first in (0, 1, 127, 128, 255):
            data = bytes([first]) * length
            assert rb.string_size(data) == len(rlp.encode(data))
            assert rb.string_size_from_length(length, first) == len(rlp.encode(data))

            assert rb.list_size(length) == len(rlp.encode([b"\x00"] * length))
            count += 1
    for first in range(256):
        assert rb.string_size_from_length(1, first) == len(rlp.encode(bytes([first])))
        count += 1
    print("RLP string/list thresholds and one-byte exceptions: %d cases" % count)


def check_profile_boundaries(native):
    lengths = (0, 1, 2, 31, 32, 54, 55, 56, 57, 127, 128, 211, 242, 243,
               252, 253, 254, 255, 256, 257, 299, 300, 301)
    rng = random.Random(20261019)
    count = 0
    profiles = [replace(rb.REFERENCE_PROFILE, algorithm=bytes([value]) * length)
                for value in (0, 127, 128, 255)
                for length in (1, 8, 9, 55, 56, 255, 256)]
    profiles += [replace(rb.REFERENCE_PROFILE, seq=seq, tcp=port, udp=port,
                         ip="255.255.255.255", scheme=scheme)
                 for seq, port, scheme in (
                     (0, 0, b"a"), (127, 127, b"v4"),
                     (128, 128, b"pq1"), (255, 255, b"pq1"),
                     (256, 256, b"pq1"), (2**32, 65535, b"s" * 56),
                     (2**64 - 1, 30303, b"pq1"))]
    for profile in profiles:
        for pk_len in lengths:
            for sig_len in lengths:
                for first in (0, 128):
                    pk = bytes([first]) * pk_len
                    sig = bytes([first]) * sig_len
                    expected = encoded_size(pk, sig, profile, native)
                    assert rb.record_size(pk, sig, profile) == expected, \
                        (profile, pk_len, sig_len, first, expected)
                    count += 1
        for _ in range(40):
            pk, sig = rng.randbytes(rng.randrange(305)), rng.randbytes(rng.randrange(305))
            assert rb.record_size(pk, sig, profile) == encoded_size(pk, sig, profile, native)
            count += 1
    print("profile/length/content boundary cross-checks: %d" % count)


def check_exhaustive_reference(native):
    count = 0
    for pk_len in range(304):
        boundary = rb.max_signature_bytes(pk_len)
        for sig_len in range(304):
            pk, sig = bytes(pk_len), bytes(sig_len)
            actual = encoded_size(pk, sig, rb.REFERENCE_PROFILE, native)
            predicted = rb.record_size(pk, sig)
            assert predicted == actual, (pk_len, sig_len, actual, predicted)
            assert (actual <= rb.MAX_RECORD_SIZE) == \
                (boundary is not None and sig_len <= boundary)
            count += 1
        if pk_len == 1:
            assert rb.max_signature_bytes(pk_len, pk_first_byte=128) == boundary - 1
    print("exhaustive reference pk/signature length pairs: %d" % count)


def check_relaxed_bound_and_winternitz():
    from hbs_frontier import payload_bytes
    upper = rb.conservative_crypto_bound()
    short = replace(rb.REFERENCE_PROFILE, algorithm=b"a")
    count = 0
    for total in range(254, 330):
        for pk in range(1, total):
            assert rb.record_size_from_lengths(pk, total - pk, short) > 300
            count += 1
    for n in (16, 24, 32):
        for lgw in range(1, 257):
            for height in range(0, 21):
                size = payload_bytes(n, lgw, height)
                assert (size <= 242) == (size <= upper)
    archived = os.path.join(os.path.dirname(__file__), "..", "results", "hbs_frontier.csv")
    with open(archived, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        assert int(row["fits_budget"]) == int(int(row["payload_bytes"]) <= upper)
    print("relaxed bound: %d split exclusions; all %d archived frontier flags unchanged"
          % (count, len(rows)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", action="store_true")
    args = parser.parse_args()
    check_reference_examples()
    check_rlp_thresholds()
    check_profile_boundaries(args.native)
    check_exhaustive_reference(args.native)
    check_relaxed_bound_and_winternitz()
    print("all exact record-budget checks pass (%s encoder)" %
          ("enr.Record" if args.native else "RLP"))


if __name__ == "__main__":
    main()
