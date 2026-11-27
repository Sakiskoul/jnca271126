import argparse
import csv
import json
import math
import os

from record_budget import conservative_crypto_bound

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")


HASH_NS = None


def calibrate_hash(megabytes: int = 64, reps: int = 7):
    import hashlib
    import time
    buf = b"\x5a" * (megabytes * 1024 * 1024)
    blocks = len(buf) / 64
    hashlib.sha256(buf[:1024]).digest()
    samples = []
    for _ in range(reps):
        t0 = time.perf_counter()
        hashlib.sha256(buf).digest()
        samples.append((time.perf_counter() - t0) / blocks * 1e9)
    samples.sort()
    return samples[0], samples[-1]


def wots_lengths(n: int, lgw: int):
    len1 = -(-8 * n // lgw)
    ceiling = len1 * (2 ** lgw - 1)
    j = 0
    while 2 ** ((j + 1) * lgw) <= ceiling:
        j += 1
    return len1, j + 1


def payload_bytes(n: int, lgw: int, h: int) -> int:
    len1, len2 = wots_lengths(n, lgw)
    return n * (len1 + len2 + h + 1)


def verify_hashes_exact(n: int, lgw: int, h: int, digest: int) -> int:
    len1, len2 = wots_lengths(n, lgw)
    w = 2 ** lgw
    b = [(digest >> (lgw * i)) & (w - 1) for i in range(len1)]
    checksum = sum(w - 1 - x for x in b)
    c = [(checksum >> (lgw * j)) & (w - 1) for j in range(len2)]
    return sum(w - 1 - x for x in b) + sum(w - 1 - x for x in c) + h


def verify_hashes_worst(n: int, lgw: int, h: int) -> int:
    len1, len2 = wots_lengths(n, lgw)
    return (len1 + len2) * (2 ** lgw - 1) + h


def verify_hashes_lower(n: int, lgw: int, h: int) -> int:
    _, len2 = wots_lengths(n, lgw)
    return len2 * (2 ** lgw - 1) + h

def verify_hashes(n: int, lgw: int, h: int) -> float:
    len1, len2 = wots_lengths(n, lgw)
    w = 2 ** lgw
    return (w - 1) / 2 * len1 + (w - 1) * len2 + h


def check_bound(trials: int = 4000) -> None:
    import random
    rng = random.Random(20260909)
    for n in (1, 2, 3):
        for lgw in (1, 2, 3, 4, 8, 8 * n):
            for h in (0, 3, 7):
                lo = verify_hashes_lower(n, lgw, h)
                hi = verify_hashes_worst(n, lgw, h)
                len1, len2 = wots_lengths(n, lgw)
                seen = set()
                space = 1 << (8 * n)
                digests = range(space) if space <= trials else \
                    [rng.randrange(space) for _ in range(trials)]
                for d in digests:
                    v = verify_hashes_exact(n, lgw, h, d)
                    assert lo <= v <= hi, (n, lgw, h, d, lo, v, hi)
                    seen.add(v)
                if len1 == 1 and len2 == 1:
                    assert seen == {lo}, (n, lgw, h, sorted(seen)[:4], lo)
                if space <= trials:
                    assert min(seen) == lo, (n, lgw, h, min(seen), lo)
    print("lower bound holds and is attained on every enumerated case")


MAX_LGW = 256

HEIGHTS = tuple(range(0, 17)) + (20,)


def frontier(budget: int, n: int = 16, heights=HEIGHTS):
    rows = []
    for h in heights:
        for lgw in range(1, MAX_LGW + 1):
            s = payload_bytes(n, lgw, h)
            t = verify_hashes(n, lgw, h)
            rows.append({
                "n_bytes": n,
                "log2_w": lgw,
                "tree_height": h,
                "signatures_per_key": 2 ** h,
                "payload_bytes": s,
                "verify_hashes": round(t),
                "verify_hashes_lower": round(verify_hashes_lower(n, lgw, h)),
                "verify_hashes_worst": round(verify_hashes_worst(n, lgw, h)),
                "verify_ms": round(t * HASH_NS / 1e6, 3),
                "verify_ms_lower": round(
                    verify_hashes_lower(n, lgw, h) * HASH_NS / 1e6, 3),
                "verify_ms_worst": round(
                    verify_hashes_worst(n, lgw, h) * HASH_NS / 1e6, 3),
                "fits_budget": int(s <= budget),
            })
    return rows


def main():
    global HASH_NS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recalibrate", action="store_true", help=(
        "replace the archived platform calibration with a new local timing run"))
    args = parser.parse_args()
    os.makedirs(RESULTS, exist_ok=True)
    check_bound()
    calibration_path = os.path.join(RESULTS, "hash_calibration.json")
    if not args.recalibrate and os.path.exists(calibration_path):
        with open(calibration_path) as f:
            calibration = json.load(f)
        HASH_NS = calibration["hash_ns"]
        hash_slow = calibration["hash_ns_slowest"]
        print("using archived platform hash calibration")
    else:
        HASH_NS, hash_slow = calibrate_hash()
        with open(calibration_path, "w") as f:
            json.dump({"hash_ns": HASH_NS, "hash_ns_slowest": hash_slow,
                       "note":
                       "Fastest of seven bulk SHA-256 throughput runs on this "
                       "platform, one 64-byte compression. A calibration constant "
                       "for converting chaining-function counts to milliseconds, "
                       "not a proved lower bound on attainable runtime on any "
                       "platform. The counts are exact; the conversion is a "
                       "model."}, f, indent=2)
    print(f"calibrated hash cost: {HASH_NS:.1f} ns per 64-byte block "
          f"(slowest of the same runs {hash_slow:.1f} ns)")

    budget = conservative_crypto_bound()

    rows = frontier(budget)
    with open(os.path.join(RESULTS, "hbs_frontier.csv"), "w", newline="") as f:
        wtr = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        wtr.writeheader()
        wtr.writerows(rows)

    feasible = [r for r in rows if r["fits_budget"]]
    print(f"\nbudget {budget} B, n = 16")
    if not feasible:
        print("  no Winternitz instantiation fits")
    else:
        cheapest = min(feasible, key=lambda r: r["verify_hashes_lower"])
        smallest_w = min(r["log2_w"] for r in feasible)
        print(f"  smallest admissible Winternitz parameter: w = 2^{smallest_w}")
        print(f"  cheapest feasible point: w = 2^{cheapest['log2_w']}, "
              f"h = {cheapest['tree_height']}, "
              f"{cheapest['payload_bytes']} B, "
              f"{cheapest['verify_hashes_lower']} hashes at least "
              f"= {cheapest['verify_ms_lower']} ms, "
              f"{cheapest['signatures_per_key']} updates per key")
        for h in HEIGHTS:
            f_h = [r for r in feasible if r["tree_height"] == h]
            if f_h:
                best = min(f_h, key=lambda r: r["verify_hashes_lower"])
                print(f"    h = {h:>2}: w = 2^{best['log2_w']}, "
                      f"{best['payload_bytes']:>4} B, "
                      f"L >= {best['verify_ms_lower']:>12.3f} ms")
            else:
                print(f"    h = {h:>2}: infeasible at any w")


    sizes = {}
    with open(os.path.join(RESULTS, "record_sizes.csv")) as f:
        for r in csv.DictReader(f):
            sizes[r["scheme"]] = r


    stable = {}
    path = os.path.join(RESULTS, "verify_stability.csv")
    if os.path.exists(path):
        with open(path) as f:
            for r in csv.DictReader(f):
                stable[r["scheme"]] = r["us_median_of_medians"]
    joint = []
    with open(os.path.join(RESULTS, "verify_cost.csv")) as f:
        for r in csv.DictReader(f):
            s = sizes.get(r["scheme"])
            joint.append({
                "scheme": r["scheme"],
                "record_bytes": s["record_bytes"] if s else 141,
                "verify_us": stable.get(r["scheme"], r["verify_us_median"]),
                "verify_source": ("five-run median" if r["scheme"] in stable
                                  else "single run"),
                "family": "classical" if s is None else "post-quantum",
            })
    with open(os.path.join(RESULTS, "trilemma.csv"), "w", newline="") as f:
        wtr = csv.DictWriter(f, fieldnames=list(joint[0].keys()))
        wtr.writeheader()
        wtr.writerows(joint)
    print(f"\n{len(joint)} measured points written to trilemma.csv")


if __name__ == "__main__":
    main()
