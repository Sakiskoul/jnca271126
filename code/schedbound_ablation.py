import csv
import io
import os
import sys

from run_hermes_experiments import RESULTS, h4_scheduling_bound, write


def summary(rows):
    promoted = [r for r in rows if r["within_bound"] != ""]
    configs = {(r["adv_sources"], r["budget"], r["global_per_source"],
                r["cand_ttl"]) for r in rows}
    return {
        "runs": len(rows),
        "configurations": len(configs),
        "promoted": len(promoted),
        "within_bound": sum(int(r["within_bound"]) for r in promoted),
        "short_lifetime_runs": sum(1 for r in rows
                                   if int(r["ttl_sufficient"]) == 0),
    }


def stored(name):
    with io.open(os.path.join(RESULTS, name), encoding="utf-8") as f:
        return [{k: v for k, v in r.items()} for r in csv.DictReader(f)]


def as_text(rows):
    return [{k: str(v) for k, v in r.items()} for r in rows]


def main():
    recent = h4_scheduling_bound(displace="recent")
    if as_text(recent) != stored("hermes_schedbound.csv"):
        print("the specified rule no longer reproduces hermes_schedbound.csv; "
              "not writing the ablation")
        return 1
    print("specified rule reproduces hermes_schedbound.csv:", summary(recent))

    age = h4_scheduling_bound(displace="age")
    write(age, "hermes_schedbound_age.csv")
    print("age tie-break:", summary(age))
    return 0


if __name__ == "__main__":
    sys.exit(main())
