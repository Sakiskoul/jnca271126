import argparse
import os
import re
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
TARGETS = (("nist-v2", "lvl1"), ("nist-v2", "lvl3"), ("nist-v2", "lvl5"),
           ("nist-v3", "p324_3"), ("nist-v3", "p500_27"), ("nist-v3", "p664_17"))


def build(root, out_dir, ver, var):
    bdir = os.path.join(root, "build-%s-ref" % ver)
    nin = open(os.path.join(bdir, "build.ninja"), encoding="utf-8").read()
    obj = "build apps/CMakeFiles/benchmark_%s.dir/benchmark.c.obj" % var
    i = nin.index(obj)
    block = nin[i:i + 6000]
    defines = re.search(r"\n  DEFINES = (.*)", block).group(1)
    includes = re.search(r"\n  INCLUDES = (.*)", block).group(1)
    j = nin.index("build apps/benchmark_%s.exe" % var)
    libs = re.search(r"\n  LINK_LIBRARIES = (.*)", nin[j:j + 6000]).group(1)
    libs = " ".join(t if t.startswith("-l") or ":" in t
                    else os.path.join(bdir, t).replace("\\", "/") for t in libs.split())
    out = os.path.join(out_dir, "sqisign_%s_%s.dll" % (ver.replace("nist-", ""), var))
    src = os.path.join(HERE, "shim_v2.c" if ver == "nist-v2" else "shim.c")
    cmd = "gcc -O2 -std=gnu11 -flto=auto -DNDEBUG -shared -o %s %s %s %s %s" % (
        out, src, defines, includes, libs)
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    print(os.path.basename(out), "ok" if r.returncode == 0 else "FAIL", r.stderr[-400:])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", default=HERE)
    a = ap.parse_args()
    for ver, var in TARGETS:
        build(a.root, a.out, ver, var)


if __name__ == "__main__":
    main()
