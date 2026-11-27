import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "results", "wan_rev")
OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=30"]
FILES = ("hermes_session.py", "hermes_net.py", "kem_auth.py", "run_wan_rev_node.py")


class Remote:
    def __init__(self, a):
        self.ssh_bin, self.scp_bin = a.ssh, a.scp
        self.dir, self.py = a.remote_dir, a.remote_python

    def ssh(self, host, cmd, timeout=600):
        p = subprocess.run([self.ssh_bin] + OPTS + [host, cmd], capture_output=True,
                           text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr

    def scp_to(self, host, files):
        p = subprocess.run([self.scp_bin] + OPTS + list(files) + ["%s:%s/" % (host, self.dir)],
                           capture_output=True, text=True, timeout=300)
        if p.returncode:
            raise SystemExit("scp to %s failed: %s" % (host, p.stderr))

    def scp_from(self, host, remote, local):
        p = subprocess.run([self.scp_bin] + OPTS + ["%s:%s" % (host, remote), local],
                           capture_output=True, text=True, timeout=300)
        if p.returncode:
            raise SystemExit("scp from %s failed: %s" % (host, p.stderr))

    def stop(self, host):
        self.ssh(host, "pkill -f 'run_wan_rev_node[.]py serve' >/dev/null 2>&1; "
                       "tail -2 ~/%s/serve_rev.log" % self.dir)

    def start(self, host, name, ids, base):
        self.stop(host)
        rc, out, err = self.ssh(host, (
            "cd ~/%s || exit 1; rm -f card_rev.json; "
            "nohup nice -n 19 %s run_wan_rev_node.py serve --announce-host %s --ids %d "
            "--base-port %d > serve_rev.log 2>&1 < /dev/null & sleep 15; "
            "cat card_rev.json") % (self.dir, self.py, host, ids, base))
        if rc or not out.strip().startswith("["):
            raise SystemExit("responder on %s did not start: %s %s" % (host, out, err))
        card = json.loads(out)
        path = os.path.join(OUT, "card_%s.json" % name)
        json.dump(card, open(path, "w"), indent=1)
        print("%s: %d responders" % (name, len(card)), flush=True)
        return path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host-a", required=True)
    ap.add_argument("--host-b", required=True)
    ap.add_argument("--name-a", default="a")
    ap.add_argument("--name-b", default="b")
    ap.add_argument("--client-name", default="client")
    ap.add_argument("--remote-dir", default="hermes_pq_wan")
    ap.add_argument("--remote-python", default="python3")
    ap.add_argument("--ssh", default="ssh")
    ap.add_argument("--scp", default="scp")
    ap.add_argument("--rounds", type=int, default=50)
    ap.add_argument("--ids", type=int, default=4)
    ap.add_argument("--base-port", type=int, default=40500)
    ap.add_argument("--paths", default="client,servers",
                    help="client (two paths from this machine), servers (A to B)")
    a = ap.parse_args()
    paths = set(a.paths.split(","))
    remote = Remote(a)
    hosts = ((a.host_a, a.name_a), (a.host_b, a.name_b))
    os.makedirs(OUT, exist_ok=True)
    files = [os.path.join(HERE, f) for f in FILES]
    for host, _ in hosts:
        remote.scp_to(host, files)
    cards = {}
    try:
        for host, name in hosts:
            cards[host] = remote.start(host, name, a.ids, a.base_port)
        for host, name in (hosts if "client" in paths else ()):
            label = "%s-%s" % (a.client_name, name)
            out = os.path.join(OUT, "wan_rev_%s.csv" % label)
            p = subprocess.run([sys.executable, os.path.join(HERE, "run_wan_rev_node.py"),
                                "dial", "--host", host, "--card", cards[host],
                                "--rounds", str(a.rounds), "--label", label, "--out", out],
                               capture_output=True, text=True, timeout=3600)
            print("== %s\n%s" % (label, p.stdout[-800:]), flush=True)
            if p.returncode:
                print(p.stderr[-800:])
        if "servers" not in paths:
            return
        label = "%s-%s" % (a.name_a, a.name_b)
        remote.scp_to(a.host_a, [cards[a.host_b]])
        rc, out, err = remote.ssh(a.host_a, (
            "cd ~/%s || exit 1; nice -n 19 %s run_wan_rev_node.py dial "
            "--host %s --card %s --rounds %d --label %s "
            "--out wan_rev_%s.csv 2>&1 | tail -8")
            % (a.remote_dir, a.remote_python, a.host_b,
               os.path.basename(cards[a.host_b]), a.rounds, label, label), timeout=3600)
        print("== %s\n%s %s" % (label, out[-800:], err[-300:]), flush=True)
        remote.scp_from(a.host_a, "%s/wan_rev_%s.csv" % (a.remote_dir, label),
                        os.path.join(OUT, "wan_rev_%s.csv" % label))
        for host, name in hosts:
            rc, out, err = remote.ssh(host, "uname -sr; %s -c "
                                            "'import oqs; print(oqs.oqs_version())' 2>&1 "
                                            "| tail -1; nproc" % a.remote_python)
            open(os.path.join(OUT, "host_%s.txt" % name), "w").write(out)
    finally:
        for host, _ in hosts:
            remote.stop(host)
    print("done", flush=True)


if __name__ == "__main__":
    main()
