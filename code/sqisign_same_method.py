import csv
import ctypes
import json
import os
import statistics as st
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "..", "results")
SHIM_DIR = os.environ.get("SQISIGN_SHIM_DIR", os.path.join(HERE, "..", "sqisign_shim"))
MINGW_BIN = os.environ.get("MINGW_BIN", "")
SETS = [("2.0", "lvl1", 1), ("2.0", "lvl3", 3), ("2.0", "lvl5", 5),
        ("3.0", "p324_3", 1), ("3.0", "p500_27", 3), ("3.0", "p664_17", 5)]
SIGN_REPS = {"2.0": 5, "3.0": 20}


def load(version, variant):
    if MINGW_BIN and os.path.isdir(MINGW_BIN):
        os.add_dll_directory(MINGW_BIN)
    os.add_dll_directory(os.path.abspath(SHIM_DIR))
    name = "sqisign_v%s_%s.dll" % (version.split(".")[0], variant)
    lib = ctypes.CDLL(os.path.join(SHIM_DIR, name))
    for f in ("shim_pk_bytes", "shim_sk_bytes", "shim_sig_bytes"):
        getattr(lib, f).restype = ctypes.c_int
    return lib


def time_set(version, variant):
    import measure_records as m
    lib = load(version, variant)
    pkb, skb, sgb = lib.shim_pk_bytes(), lib.shim_sk_bytes(), lib.shim_sig_bytes()
    pk = ctypes.create_string_buffer(pkb)
    sk = ctypes.create_string_buffer(skb)
    digest = os.urandom(32)
    t = time.perf_counter()
    assert lib.shim_keypair(pk, sk) == 0
    keypair_ms = (time.perf_counter() - t) * 1e3
    sign_ms = []
    if version == "3.0":
        sig = ctypes.create_string_buffer(sgb)
        siglen = ctypes.c_ulonglong(0)
        def verify():
            return lib.shim_verify(sig, siglen.value, digest, 32, pk) == 0
        for _ in range(SIGN_REPS[version]):
            t = time.perf_counter()
            assert lib.shim_sign(sig, ctypes.byref(siglen), digest, 32, sk) == 0
            sign_ms.append((time.perf_counter() - t) * 1e3)
            assert verify(), "a produced signature failed to verify"
    else:
        sm = ctypes.create_string_buffer(sgb + 32)
        smlen = ctypes.c_ulonglong(0)
        mout = ctypes.create_string_buffer(sgb + 32)
        mlen = ctypes.c_ulonglong(0)
        def verify():
            return lib.shim_open(mout, ctypes.byref(mlen), sm, smlen.value, pk) == 0
        for _ in range(SIGN_REPS[version]):
            t = time.perf_counter()
            assert lib.shim_sign_attached(sm, ctypes.byref(smlen), digest, 32, sk) == 0
            sign_ms.append((time.perf_counter() - t) * 1e3)
            assert verify(), "a produced signature failed to verify"
    for _ in range(m.WARMUP):
        assert verify()
    samples = []
    for _ in range(m.VERIFY_REPS):
        t0 = time.perf_counter()
        ok = verify()
        samples.append((time.perf_counter() - t0) * 1e6)
        assert ok
    return dict(pk=pkb, sig=sgb, verify_us=st.median(samples),
                keypair_ms=keypair_ms, sign_ms=st.median(sign_ms))


def in_big_stack(fn, *args):
    import threading
    box = {}

    def target():
        try:
            box["value"] = fn(*args)
        except BaseException as exc:
            box["error"] = exc
    threading.stack_size(64 * 1024 * 1024)
    t = threading.Thread(target=target)
    t.start()
    t.join()
    if "error" in box:
        raise box["error"]
    return box["value"]


def one_run():
    import measure_records as m
    out = {"classical": m.classical_verify_cost()["verify_us_median"],
           "ML-DSA-44": m.verify_cost("ML-DSA-44")["verify_us_median"],
           "Falcon-512": m.verify_cost("Falcon-512")["verify_us_median"]}
    for version, variant, level in SETS:
        out["%s/%s" % (version, variant)] = in_big_stack(time_set, version, variant)
    return out


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--one":
        print("@@" + json.dumps(one_run()))
        return
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    results = []
    for i in range(runs):
        r = subprocess.run([sys.executable, os.path.abspath(__file__), "--one"],
                           cwd=HERE, capture_output=True, text=True, check=True)
        line = [l for l in r.stdout.splitlines() if l.startswith("@@")][0]
        results.append(json.loads(line[2:]))
        print("run %d done" % (i + 1), flush=True)
    rows = []
    for version, variant, level in SETS:
        key = "%s/%s" % (version, variant)
        v = [r[key]["verify_us"] for r in results]
        ratios = [r[key]["verify_us"] / r["classical"] for r in results]
        rows.append(dict(
            scheme="SQIsign %s %s" % (version, variant), version=version, level=level,
            pk_bytes=results[0][key]["pk"], sig_bytes=results[0][key]["sig"],
            runs=runs, verify_us_median_of_medians=round(st.median(v), 1),
            verify_us_min=round(min(v), 1), verify_us_max=round(max(v), 1),
            ratio_to_classical_median=round(st.median(ratios), 2),
            ratio_to_classical_min=round(min(ratios), 2),
            ratio_to_classical_max=round(max(ratios), 2),
            keypair_ms_median=round(st.median(r[key]["keypair_ms"] for r in results), 2),
            sign_ms_median=round(st.median(r[key]["sign_ms"] for r in results), 2),
            method="wall clock, Python ctypes, same loop as liboqs binding"))
    for name in ("classical", "ML-DSA-44", "Falcon-512"):
        v = [r[name] for r in results]
        rows.append(dict(scheme=name, version="", level="", pk_bytes="", sig_bytes="",
                         runs=runs, verify_us_median_of_medians=round(st.median(v), 1),
                         verify_us_min=round(min(v), 1), verify_us_max=round(max(v), 1),
                         ratio_to_classical_median=round(st.median(
                             r[name] / r["classical"] for r in results), 2),
                         ratio_to_classical_min="", ratio_to_classical_max="",
                         keypair_ms_median="", sign_ms_median="",
                         method="wall clock, Python binding (same run)"))
    with open(os.path.join(RESULTS, "sqisign_same_method.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r["scheme"], r["verify_us_median_of_medians"], r["ratio_to_classical_median"],
              r["keypair_ms_median"], r["sign_ms_median"])


if __name__ == "__main__":
    main()
