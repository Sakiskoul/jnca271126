import argparse
import asyncio
import csv
import hashlib
import json
import os
import platform
import socket
import statistics as st
import sys
import time
from functools import lru_cache
from datetime import datetime, timezone

import oqs
import sota_baselines as sb
import sota_records as sr
from hermes_net import IDEAL, promote_folded as promote
from hermes_net import run_responder_folded as run_responder
from hermes_session import Responder

RESULTS = os.path.join(os.path.dirname(__file__), "..", "results")
BUCKET, ALPHA = 16, 3
BENCHMARK_VERSION = "2.0-verified-wire-contacts"
FIXED_SIGNATURE_ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
SEL_SINGLE, SEL_BUCKET, SEL_HINTS, SEL_HINT_SINGLE = b"\x00", b"\x01", b"\x02", b"\x03"


async def start_services(args):
    if args.alg not in FIXED_SIGNATURE_ALGORITHMS:
        raise ValueError("exact benchmark wire accounting requires a fixed-length ML-DSA profile")
    host = getattr(args, "bind", "0.0.0.0")
    advertised = socket.gethostbyname(args.endpoint.rsplit(":", 1)[0])
    responders, servers, outcomes = [], [], []
    for i in range(BUCKET):
        responder = Responder(algorithm=args.alg, seq=args.seq)
        server, port, observed = await run_responder(
            responder, host=host, port=(args.port + 1 + i) if args.port else 0,
            link=IDEAL)
        responder.endpoint = "%s:%d" % (advertised, port)
        responders.append(responder)
        servers.append(server)
        outcomes.append(observed)
    single = sr.from_responders(responders[:1])
    bucket = sr.from_responders(responders)
    hints = sr.hints_from_responders(responders)
    hint_single = sr.hints_from_responders(responders[:1])
    objects = {SEL_SINGLE: single.blob, SEL_BUCKET: bucket.blob,
               SEL_HINTS: hints.blob, SEL_HINT_SINGLE: hint_single.blob}
    loop = asyncio.get_running_loop()
    udp, _ = await loop.create_datagram_endpoint(
        lambda: sb.BaselineServer(objects), local_addr=(host, args.port))
    sb.widen(udp)
    port = udp.get_extra_info("sockname")[1]

    async def stream(reader, writer):
        try:
            sel = await reader.readexactly(1)
            blob = objects[sel]
            writer.write(len(blob).to_bytes(4, "big") + blob)
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, KeyError):
            pass
        finally:
            writer.close()

    tcp = await asyncio.start_server(stream, host, port)
    return {"udp": udp, "tcp": tcp, "servers": servers,
            "responders": responders, "outcomes": outcomes, "port": port,
            "single": single, "bucket": bucket, "hints": hints}


async def close_services(services):
    services["udp"].close()
    servers = [services["tcp"]] + services["servers"]
    for server in servers:
        server.close()
    await asyncio.gather(*(server.wait_closed() for server in servers))
    for responder in services["responders"]:
        responder._signer.free()


async def serve(args):
    services = await start_services(args)
    print("Version %s. %d independent responder keys, one shared host/process."
          % (BENCHMARK_VERSION, BUCKET))
    print("Discovery UDP/TCP on %d. Inline bucket %d B, hint bucket %d B."
          % (services["port"], len(services["bucket"]), len(services["hints"])))


    first = services["responders"][0]
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, "sota_card.txt"), "w", encoding="utf-8") as stream:
        stream.write("--hint %s --endpoint %s --seq %d --alg %s --port %d\n" % (
            first.node_id.hex(), first.endpoint, first.seq, args.alg, services["port"]))
    try:
        async with services["tcp"]:
            await services["tcp"].serve_forever()
    finally:
        await close_services(services)


@lru_cache(maxsize=1024)
def promotion_wire(algorithm, endpoint, seq=1):
    if algorithm not in FIXED_SIGNATURE_ALGORITHMS:
        raise ValueError("variable-length signatures require actual per-exchange byte instrumentation")
    from hermes_net import HELLO1, PROOF1, frame
    from hermes_session import CHALLENGE_BYTES, KEM, encode_hint, pack_fields
    with oqs.KeyEncapsulation(KEM) as kem:
        details = kem.details
    with oqs.Signature(algorithm) as sig:
        signature = sig.details
    hello = frame(HELLO1, pack_fields(
        b"\0" * 32, b"\0" * CHALLENGE_BYTES,
        encode_hint(b"\0" * 32, endpoint, seq),
        b"\0" * details["length_public_key"]))
    proof = frame(PROOF1, pack_fields(
        algorithm.encode(), b"\0" * signature["length_public_key"],
        b"\0" * details["length_ciphertext"],
        b"\0" * signature["length_signature"]))
    return len(hello), len(proof)


async def promotions(args, hints):
    me = os.urandom(32)

    async def contact(hint):
        node_id, endpoint, seq = hint
        host, port = endpoint.rsplit(":", 1)
        result = await promote(me, node_id, endpoint, seq, host, int(port),
                               IDEAL, timeout=10.0)
        if not result[0]:
            raise RuntimeError("promotion failed: " + result[2])
        return promotion_wire(args.alg, endpoint, seq)
    wire = await asyncio.gather(*(contact(hint) for hint in hints))
    return {"bytes_up": 0, "bytes_down": 0,
            "stream_up": sum(x[0] for x in wire),
            "stream_down": sum(x[1] for x in wire),
            "datagrams_up": 0, "datagrams_down": 0, "retries": 0}


async def one_run(scheme, workload, addr, args, frags, cookie, expect):
    sel = SEL_SINGLE if workload == "single" else SEL_BUCKET
    t0 = time.perf_counter()
    if scheme == "hermes":
        selector = SEL_HINT_SINGLE if workload == "single" else SEL_HINTS
        blob, counters = await sb.fetch_qbf(selector, addr, 1)
        hints = sr.decode_hints(blob, 1 if workload == "single" else BUCKET)


        if workload == "bucket" and not hasattr(args, "observed_bucket_hints"):
            args.observed_bucket_hints = [
                {"node_id": node.hex(), "endpoint": endpoint, "seq": seq}
                for node, endpoint, seq in hints]
        contacts = 1 if workload == "single" else args.contacts
        if not 1 <= contacts <= len(hints):
            raise ValueError("invalid contacted-hint count")
        more = await promotions(args, hints[:contacts])
        for key in counters:
            counters[key] += more.get(key, 0)
        ok = True
    else:
        if scheme == "standard":
            blob, counters = await sb.fetch_standard(sel, addr, args.host, args.port)
        elif scheme == "arrf":
            blob, counters = await sb.fetch_arrf(sel, addr)
        elif scheme == "qbf":
            blob, counters = await sb.fetch_qbf(sel, addr, frags["qbf"])
        elif scheme == "turbodns":
            blob, counters = await sb.fetch_turbodns(
                sel, addr, args.host, args.port, cookie)
        else:
            raise ValueError(scheme)
        ok = expect.verify(blob)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return elapsed_ms, counters, ok


async def tcp_rtt_async(host, port, trials=1):
    samples = []
    for _ in range(trials):
        t0 = time.perf_counter()
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), 5)
        samples.append((time.perf_counter() - t0) * 1000.0)
        writer.close()
        await writer.wait_closed()
    return samples


def variants(scheme, workload, contacts=(ALPHA, BUCKET)):
    return tuple(contacts) if scheme == "hermes" and workload == "bucket" else (1,)


def write_csv(path, rows):
    if not rows:
        raise ValueError("refusing to write an empty result file: " + path)
    with open(path, "w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


async def dial(args):
    args.host = socket.gethostbyname(args.host)
    addr = (args.host, args.port)
    connects = await tcp_rtt_async(*addr, trials=10)

    single, bucket = sr.single(args.alg), sr.bucket(args.alg, BUCKET)
    cookie, _ = await sb.turbodns_cookie(addr)
    schemes = ("standard", "arrf", "qbf", "turbodns", "hermes")
    rows, raw, rtts = [], [], []
    for workload, obj in (("single", single), ("bucket", bucket)):
        frags = {"qbf": sb.fragment_count(len(obj), sb.QBF_HEADER)}
        trials = args.trials if workload == "single" else getattr(
            args, "bucket_trials", max(8, args.trials // 3))
        plan = [(scheme, contacts) for scheme in schemes for contacts in
                variants(scheme, workload, getattr(args, "contact_counts", (3, 16)))]
        state = {pair: [] for pair in plan}


        for scheme, contacts in plan:
            args.contacts = contacts
            _, _, ok = await one_run(scheme, workload, addr, args, frags, cookie, obj)
            if not ok:
                raise RuntimeError("warm-up authentication failed")
        for trial in range(trials):
            sample = (await tcp_rtt_async(*addr))[0]
            rtts.append({"workload": workload, "trial": trial, "tcp_connect_ms": sample})
            for j in range(len(plan)):
                scheme, contacts = plan[(trial + j) % len(plan)]
                args.contacts = contacts
                error, counters, elapsed, ok = "", {}, None, False
                try:
                    elapsed, counters, ok = await one_run(
                        scheme, workload, addr, args, frags, cookie, obj)
                    if not ok:
                        raise RuntimeError("delivered records did not verify")
                except Exception as exc:
                    error = "%s: %s" % (type(exc).__name__, exc)
                label = "hermes(%d)" % contacts if scheme == "hermes" and workload == "bucket" else scheme
                record = {"benchmark_version": BENCHMARK_VERSION,
                          "workload": workload, "scheme": label, "trial": trial,
                          "contacts": contacts if scheme == "hermes" else (1 if workload == "single" else BUCKET),
                          "elapsed_ms": elapsed, "verified": int(ok), "error": error,
                          "independent_tcp_connect_ms": sample}
                for key in ("bytes_up", "bytes_down", "stream_up", "stream_down",
                            "datagrams_up", "datagrams_down", "retries"):
                    record[key] = counters.get(key, 0)
                raw.append(record)
                state[(scheme, contacts)].append(record)
        path_rtt = st.median(r["tcp_connect_ms"] for r in rtts if r["workload"] == workload)
        for scheme, contacts in plan:
            attempts = state[(scheme, contacts)]
            good = [record for record in attempts if record["verified"] and not record["error"]]
            if not good:
                raise RuntimeError("no valid %s/%s attempts: %s" % (workload, scheme, attempts[0]["error"]))
            times = sorted(r["elapsed_ms"] for r in good)
            last = good[-1]
            row = {"benchmark_version": BENCHMARK_VERSION, "workload": workload,
                   "scheme": last["scheme"], "trials": len(times),
                   "attempts": trials, "median_ms": st.median(times),
                   "p95_ms": times[min(len(times)-1, int(.95 * len(times)))],
                   "path_rtt_ms": path_rtt, "rtt_method": "independent_tcp_connect",
                   "failed": trials-len(good), "object_bytes": len(obj)}
            for key in ("bytes_up", "bytes_down", "stream_up", "stream_down",
                        "datagrams_up", "datagrams_down"):
                row[key] = last[key]
            row["retransmits"] = sum(r["retries"] for r in good)
            rows.append(row)
            print("%-7s %-12s %8.3f ms, verified %d/%d" % (
                workload, row["scheme"], row["median_ms"], len(good), trials))
    os.makedirs(RESULTS, exist_ok=True)
    label = args.label.replace(".", "_")
    if not label.startswith(("corrected_", "v2_")):
        label = "v2_" + label
    stem = os.path.join(RESULTS, "sota_" + label)
    write_csv(stem + ".csv", rows)
    write_csv(stem + "_trials.csv", raw)
    write_csv(stem + "_rtt.csv", rtts)
    hashes = {}
    for name in ("run_sota_bench.py", "sota_records.py", "sota_baselines.py",
                 "hermes_net.py", "hermes_session.py", "enr.py"):
        with open(os.path.join(os.path.dirname(__file__), name), "rb") as source:
            hashes[name] = hashlib.sha256(source.read()).hexdigest()
    with open(stem + "_metadata.json", "w", encoding="utf-8") as stream:
        json.dump({"benchmark_version": BENCHMARK_VERSION,
                   "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                   "python": sys.version, "platform": platform.platform(),
                   "liboqs_version": str(oqs.oqs_version()),
                   "liboqs_python_version": str(oqs.oqs_python_version()),
                   "algorithm": args.alg, "label": args.label,
                   "transport": "real UDP and TCP sockets",
                   "network": getattr(args, "network_description", "configured host path"),
                   "identities": BUCKET, "responder_placement": "one host/process, shared event loop and CPU",
                   "wire_decoded_bucket_hints": getattr(args, "observed_bucket_hints", []),
                   "timing_boundary": "before discovery query through final requested signature verification",
                   "traffic_boundary": "application bytes, excludes TCP/IP headers and ACKs",
                   "warm_turbodns_cookie": True, "qbf_fragment_count_known": True,
                   "warmup": "one full unreported attempt per workload/scheme/contact count",
                   "initial_connect_samples_ms": connects,
                   "source_sha256": hashes}, stream, indent=2)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("serve", "dial"):
        command = sub.add_parser(name)
        command.add_argument("--port", type=int, default=40405)
        command.add_argument("--endpoint", default="127.0.0.1:40406")
        command.add_argument("--seq", type=int, default=1)
        command.add_argument("--alg", default="ML-DSA-44", choices=FIXED_SIGNATURE_ALGORITHMS)
        if name == "dial":
            command.add_argument("--host", required=True)
            command.add_argument("--hint", help="deprecated; contacts are decoded from fetched records")
            command.add_argument("--trials", type=int, default=40)
            command.add_argument("--label")
    args = parser.parse_args()
    if args.mode == "dial":
        args.label = args.label or args.host
    return asyncio.run(serve(args) if args.mode == "serve" else dial(args))


if __name__ == "__main__":
    sys.exit(main() or 0)

