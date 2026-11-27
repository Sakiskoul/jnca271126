import csv
import argparse
import glob
import hashlib
import io
import json
import os
import re

import sota_baselines as sb

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "..", "results")


PACKET_OVERHEAD = 87
FINDNODE_DATAGRAM = 105
PAYLOAD = 1193
PACKET_LIMIT = PACKET_OVERHEAD + PAYLOAD


NODES_OVERHEAD = 17
LOSS = 0.02
RECORD_CAP = 300
INLINE_RECORD = 3792
HINT_RECORD = 70


HEADER = {"arrf": sb.ARRF_HEADER, "qbf": sb.QBF_HEADER}

def fragment_data_capacity(scheme):
    return PAYLOAD - NODES_OVERHEAD - HEADER[scheme]

def fragment_packet_sizes(scheme, object_bytes):
    if object_bytes <= 0:
        raise ValueError("a fragmented object must have positive length")
    usable = fragment_data_capacity(scheme)
    if usable <= 0:
        raise ValueError("fragment framing exhausts the packet budget")
    return [PACKET_OVERHEAD + NODES_OVERHEAD + HEADER[scheme]
            + min(usable, object_bytes-offset)
            for offset in range(0, object_bytes, usable)]


def promotion_bytes(algorithm="ML-DSA-44", form="folded"):
    with io.open(os.path.join(RESULTS, "promotion_wire.csv"),
                 encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (row["algorithm"] == algorithm
                    and row.get("form", "folded") == form):
                return int(row["total"])
    raise SystemExit("no wire measurement for " + algorithm)


def scheme_shape(scheme, object_bytes, hint_bytes):
    if scheme == "standard":
        return 1, 1, 0, object_bytes
    if scheme == "turbodns":
        return 1, 1, 0, object_bytes
    if scheme in HEADER:
        h = HEADER[scheme]
        packets = fragment_packet_sizes(scheme, object_bytes)
        frags = len(packets)
        payload = object_bytes + frags * h
        return frags, frags, payload, 0
    if scheme.startswith("hermes"):
        contacts = int(re.search(r"\((\d+)\)", scheme).group(1)) \
            if "(" in scheme else 1
        return 1, 1, hint_bytes, contacts * promotion_bytes()
    raise ValueError(scheme)


def amplification(req_dg, resp_dg, payload):
    if resp_dg == 0 or payload == 0:
        return None
    answer = payload + resp_dg * (NODES_OVERHEAD + PACKET_OVERHEAD)
    return answer / (req_dg * FINDNODE_DATAGRAM)
def traffic(req_dg, resp_dg, payload, stream):
    return (req_dg * FINDNODE_DATAGRAM
            + payload + resp_dg * (NODES_OVERHEAD + PACKET_OVERHEAD)
            + stream)


def all_datagrams_arrive(req_dg, resp_dg, loss=LOSS):
    return (1.0 - loss) ** (req_dg + resp_dg)


def load(label):
    path = os.path.join(RESULTS, "sota_%s.csv" % label.replace(".", "_"))
    with io.open(path, encoding="utf-8") as f:
        return {(r["workload"], r["scheme"]): r for r in csv.DictReader(f)}

def paths():
    out = []
    for f in sorted(glob.glob(os.path.join(RESULTS, "sota_*.csv"))):
        label = re.sub(r"^sota_|[.]csv$", "", os.path.basename(f))


        if "loopback" in label or "local" in label:
            continue
        with io.open(f, encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        if not rows or not {"workload", "scheme", "path_rtt_ms"} <= set(rows[0]):
            continue
        out.append((label, float(rows[0]["path_rtt_ms"]),
                    {(r["workload"], r["scheme"]): r for r in rows}))
    return sorted(out, key=lambda t: t[1])


SCHEMES = ["standard", "arrf", "qbf", "turbodns", "hermes(3)", "hermes(16)"]


def table(object_bytes=60672, hint_bytes=1120):
    rows = []
    for scheme in SCHEMES:
        req, resp, payload, stream = scheme_shape(scheme, object_bytes,
                                                  hint_bytes)


        record = HINT_RECORD if scheme.startswith("hermes") else INLINE_RECORD
        rows.append({
            "scheme": scheme,
            "record_bytes": record,
            "fits_cap": record <= RECORD_CAP,
            "request_datagrams": req,
            "response_datagrams": resp,
            "datagrams": req + resp,
            "payload_bytes": payload,
            "stream_bytes": stream,
            "traffic_bytes": traffic(req, resp, payload, stream),
            "amplification": amplification(req, resp, payload),
            "udp_datagrams": req + resp,
            "all_arrive": all_datagrams_arrive(req, resp),
            "uses_stream": stream > 0,
        })
    return rows


def _sha256_file(path):
    with open(path, "rb") as stream:
        return hashlib.sha256(stream.read()).hexdigest()


def model_metadata():
    files = [os.path.join(HERE, "sota_derived.py"),
             os.path.join(HERE, "nodes_message.py"),
             os.path.join(RESULTS, "promotion_wire.csv")]
    return {
        "evidence": "analytical communication model, not packet capture or loopback byte counts",
        "packet_limit_bytes": PACKET_LIMIT,
        "packet_overhead_bytes": PACKET_OVERHEAD,
        "nodes_framing_bytes_per_response": NODES_OVERHEAD,
        "fragment_data_capacity_bytes": {scheme: fragment_data_capacity(scheme)
                                          for scheme in HEADER},
        "fragment_packet_sizes_bytes": {scheme: fragment_packet_sizes(scheme, 60672)
                                         for scheme in HEADER},
        "bucket_inline_object_bytes": 60672,
        "bucket_hint_bytes": 1120,
        "traffic_boundary": "full modeled discovery packets plus stream application bytes; excludes TCP/IP headers, acknowledgements and retransmissions",
        "loopback_harness": "separate custom framing without the NODES envelope; preserved measured byte counts need not match this model",
        "source_sha256": {os.path.relpath(path, os.path.dirname(HERE)).replace(os.sep, "/"):
                           _sha256_file(path)
                           for path in files},
    }


def write_results():
    rows = table()
    with io.open(os.path.join(RESULTS, "sota_communication_model.csv"),
                 "w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    with io.open(os.path.join(RESULTS, "sota_communication_model.json"),
                 "w", encoding="utf-8") as stream:
        json.dump(model_metadata(), stream, indent=2)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.write:
        write_results()
    if args.check:
        with io.open(os.path.join(RESULTS, "sota_communication_model.csv"),
                     encoding="utf-8", newline="") as stream:
            recorded = list(csv.DictReader(stream))
        expected = [{key: str(value) if value is not None else ""
                     for key, value in row.items()} for row in table()]
        if recorded != expected:
            raise SystemExit("communication model CSV differs from recomputation")
        with io.open(os.path.join(RESULTS, "sota_communication_model.json"),
                     encoding="utf-8") as stream:
            if json.load(stream) != model_metadata():
                raise SystemExit("communication model metadata differs from recomputation")
        print("Analytical communication rows and capped fragment sizes reproduce exactly.")
        return 0
    print("%-12s %5s %5s %10s %10s %8s %9s"
          % ("scheme", "req", "resp", "payload", "traffic", "amp",
             "udp intact"))
    for r in table():
        amp = "stream" if r["amplification"] is None \
            else "%.1f" % r["amplification"]
        print("%-12s %5d %5d %10d %10d %8s %8.1f%%%s"
              % (r["scheme"], r["request_datagrams"], r["response_datagrams"],
                 r["payload_bytes"], r["traffic_bytes"], amp,
                 100 * r["all_arrive"],
                 "  + unmodelled stream" if r["uses_stream"] else ""))


if __name__ == "__main__":
    main()
