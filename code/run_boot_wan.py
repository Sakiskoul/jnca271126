import argparse
import csv
import json
import os
import random
import secrets
import socket
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "results", "boot_wan")
RUN = os.path.join(OUT, "run")
STATE = os.path.join(RUN, "state.json")
OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=30"]
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

HONEST_PER_HOST = 64
HONEST_BASE = 41000
ADV_BASE = 42000
JOIN_BASE = 44000
MINTED = 16
PEERS = 16
BOOT_PEERS = 48
LOOKUPS = 11
SEQ_HONEST = 1
SEQ_FORGED = 1000
PLAN = ([(8, c, 0.0) for c in range(9)] + [(8, c, 0.25) for c in (3, 6, 7)]
        + [(20, c, 0.0) for c in (0, 16, 18, 19, 20)])


def key():
    while True:
        k = secrets.token_bytes(32)
        if 0 < int.from_bytes(k, "big") < ORDER:
            return k.hex()


def run(cmd, timeout=600):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if p.returncode:
        raise SystemExit("%s failed: %s %s" % (cmd[0], p.stdout[-500:], p.stderr[-500:]))
    return p.stdout


def ssh(s, host, cmd, timeout=600):
    return run([s["ssh"]] + OPTS + [host, cmd], timeout)


def scp(s, files, host, remote):
    run([s["scp"]] + OPTS + list(files) + ["%s:%s/" % (host, remote)], 600)


def enrs(bin_local, rows):
    path = os.path.join(RUN, "enr_spec.txt")
    with open(path, "w") as f:
        for k, ip, port, seq in rows:
            f.write("%s %s %d %d\n" % (k, ip, port, seq))
    return run([bin_local, "enrs", path]).split()


def prepare(a):
    os.makedirs(RUN, exist_ok=True)
    rng = random.Random(a.seed)
    ip_a, ip_b = socket.gethostbyname(a.host_a), socket.gethostbyname(a.host_b)
    honest = []
    for host, ip in ((a.host_a, ip_a), (a.host_b, ip_b)):
        for i in range(HONEST_PER_HOST):
            honest.append(dict(host=host, ip=ip, port=HONEST_BASE + i, key=key()))
    for h, e in zip(honest, enrs(a.bin_local, [(h["key"], h["ip"], h["port"], SEQ_HONEST)
                                               for h in honest])):
        h["enr"] = e
    on_a = [i for i, h in enumerate(honest) if h["host"] == a.host_a]
    on_b = [i for i, h in enumerate(honest) if h["host"] == a.host_b]
    rng.shuffle(on_a)
    rng.shuffle(on_b)
    boot = [x for pair in zip(on_a, on_b) for x in pair][:20]
    for i, h in enumerate(honest):
        others = [j for j in range(len(honest)) if j != i]
        h["peers"] = rng.sample(others, BOOT_PEERS if i in boot else PEERS)
    for host in (a.host_a, a.host_b):
        with open(os.path.join(RUN, "honest_%s.txt" % host.split(".")[0]), "w") as f:
            for h in honest:
                if h["host"] == host:
                    f.write("%s %s %d %d %s\n" % (h["key"], h["ip"], h["port"], SEQ_HONEST,
                                                  ",".join(honest[j]["enr"] for j in h["peers"])))
    adv_rows, groups = [], {}
    for g, (b, c, _) in enumerate(sorted({(b, c, 0.0) for b, c, _ in PLAN if c > 0})):
        port = ADV_BASE + 100 * g
        members = []
        for i in boot[:c]:
            members.append((honest[i]["key"], port))
            port += 1
        for _ in range(MINTED):
            members.append((key(), port))
            port += 1
        groups["%d-%d" % (b, c)] = members
        for k, p in members:
            adv_rows.append(("g%d-%d" % (b, c), k, ip_b, p, SEQ_FORGED))
    with open(os.path.join(RUN, "adversary.txt"), "w") as f:
        for row in adv_rows:
            f.write("%s %s %s %d %d\n" % row)
    forged = dict(zip([(r[1], r[3]) for r in adv_rows],
                      enrs(a.bin_local, [(r[1], r[2], r[3], r[4]) for r in adv_rows])))
    trials = []
    t = 0
    for b, c, offline in PLAN:
        boots = boot[:b]
        uncaptured = boots[c:]
        n_off = int(offline * len(uncaptured))
        for rep in range(a.trials):
            off = set(rng.sample(uncaptured, n_off)) if n_off else set()
            lines = []
            for pos, i in enumerate(boots):
                if pos < c:
                    k, p = groups["%d-%d" % (b, c)][pos]
                    lines.append(forged[(k, p)])
                elif i in off:
                    dead = enrs(a.bin_local, [(honest[i]["key"], honest[i]["ip"],
                                               HONEST_BASE + 900 + pos, SEQ_HONEST)])[0]
                    lines.append(dead)
                else:
                    lines.append(honest[i]["enr"])
            name = "join_%03d.txt" % t
            with open(os.path.join(RUN, name), "w") as f:
                f.write("%s %d\n" % (key(), JOIN_BASE + t))
                for e in lines:
                    f.write("boot %s\n" % e)
            trials.append(dict(trial=t, spec=name, boot_nodes=b, captured=c,
                               offline=n_off, rep=rep))
            t += 1
    honest_sockets = {"%s:%d" % (h["ip"], h["port"]) for h in honest}
    state = dict(host_a=a.host_a, host_b=a.host_b, ssh=a.ssh, scp=a.scp,
                 remote="%s/bootwan" % a.remote_dir, bin_linux=a.bin_linux,
                 trials=trials, honest_sockets=sorted(honest_sockets),
                 adversary_sockets=sorted("%s:%d" % (ip_b, r[3]) for r in adv_rows),
                 run_seconds=a.run_seconds)
    json.dump(state, open(STATE, "w"), indent=1)
    print("prepared %d honest nodes, %d adversarial, %d trials" % (
        len(honest), len(adv_rows), len(trials)))


def start(a):
    s = json.load(open(STATE))
    rem = s["remote"]
    for host in (s["host_a"], s["host_b"]):
        ssh(s, host, "mkdir -p ~/%s" % rem)
        files = [s["bin_linux"], os.path.join(RUN, "honest_%s.txt" % host.split(".")[0])]
        if host == s["host_b"]:
            files.append(os.path.join(RUN, "adversary.txt"))
        if host == s["host_a"]:
            files += [os.path.join(RUN, t["spec"]) for t in s["trials"]]
        scp(s, files, host, rem)
    guard = ("export TOKIO_WORKER_THREADS=4; ulimit -v 4000000; "
             "[ $(awk '/MemAvailable/ {print $2}' /proc/meminfo) -gt 2000000 ] || exit 1; ")
    for host in (s["host_a"], s["host_b"]):
        ssh(s, host, "cd ~/%s && chmod +x boot_probe && (%s nohup nice -n 19 ./boot_probe "
                     "honest honest_%s.txt %d 60 > honest.log 2>&1 < /dev/null &)"
            % (rem, guard, host.split(".")[0], s["run_seconds"]))
    ssh(s, s["host_b"], "cd ~/%s && (%s nohup nice -n 19 ./boot_probe adversary adversary.txt "
                        "%d > adversary.log 2>&1 < /dev/null &)" % (rem, guard, s["run_seconds"]))
    driver = ("sleep %d; for f in join_*.txt; do timeout 600 nice -n 19 ./boot_probe join $f %d "
              "out_${f#join_} >> join.log 2>&1; done; touch joins.done" % (a.warmup, LOOKUPS))
    ssh(s, s["host_a"], "cd ~/%s && rm -f joins.done out_*.txt && (%s nohup bash -c '%s' "
                        "> driver.log 2>&1 < /dev/null &)" % (rem, guard, driver))
    print("started, %d trials after a warm-up of %d s" % (len(s["trials"]), a.warmup))


def collect(a):
    s = json.load(open(STATE))
    rem = s["remote"]
    done = ssh(s, s["host_a"], "cd ~/%s && ls joins.done 2>/dev/null; ls out_*.txt 2>/dev/null "
                               "| wc -l" % rem)
    print(done.strip())
    if "joins.done" not in done and not a.force:
        return
    os.makedirs(os.path.join(OUT, "raw"), exist_ok=True)
    run([s["scp"]] + OPTS + ["%s:%s/out_*.txt" % (s["host_a"], rem),
                             os.path.join(OUT, "raw")], 600)
    for host, log in ((s["host_a"], "honest.log"), (s["host_b"], "honest.log"),
                      (s["host_b"], "adversary.log")):
        out = ssh(s, host, "tail -3 ~/%s/%s" % (rem, log))
        open(os.path.join(OUT, "%s_%s" % (host.split(".")[0], log)), "w").write(out)
    for host in (s["host_a"], s["host_b"]):
        ssh(s, host, "pkill -u $(id -u) -f '%s/boot_probe' >/dev/null 2>&1; true" % rem)
    honest = set(s["honest_sockets"])
    adversarial = set(s["adversary_sockets"])
    rows = []
    for t in s["trials"]:
        path = os.path.join(OUT, "raw", "out_%03d.txt" % t["trial"])
        if not os.path.exists(path):
            rows.append(dict(t, completed=0))
            continue
        h, adv, other, looks, added = set(), set(), set(), [], 0
        for line in open(path):
            f = line.split()
            if f[0] == "session":
                (h if f[2] in honest else adv if f[2] in adversarial else other).add(f[2])
            elif f[0] == "lookup":
                looks.append(int(f[2]))
            elif f[0] == "added" and f[2] == "ok":
                added += 1
        rows.append(dict(t, completed=1, boot_added=added, honest_sessions=len(h),
                         adversarial_sessions=len(adv), other_sessions=len(other),
                         contacted_honest=int(bool(h)), captured_run=int(not h),
                         lookups=len(looks), lookup_results_min=min(looks) if looks else ""))
    with open(os.path.join(OUT, "boot_wan.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=sorted({k for r in rows for k in r}))
        w.writeheader()
        w.writerows(rows)
    by = {}
    for r in rows:
        if r.get("completed"):
            by.setdefault((r["boot_nodes"], r["captured"], r["offline"]), []).append(r["captured_run"])
    for k in sorted(by):
        print("B=%d c=%d offline=%d: captured in %d of %d" % (k + (sum(by[k]), len(by[k]))))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=("prepare", "start", "collect"))
    ap.add_argument("--host-a")
    ap.add_argument("--host-b")
    ap.add_argument("--bin-linux")
    ap.add_argument("--bin-local")
    ap.add_argument("--ssh", default="ssh")
    ap.add_argument("--scp", default="scp")
    ap.add_argument("--remote-dir", default="hermes_pq_wan")
    ap.add_argument("--trials", type=int, default=8)
    ap.add_argument("--seed", type=int, default=20261127)
    ap.add_argument("--run-seconds", type=int, default=3 * 3600)
    ap.add_argument("--warmup", type=int, default=120)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    {"prepare": prepare, "start": start, "collect": collect}[a.step](a)


if __name__ == "__main__":
    main()
