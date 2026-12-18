#!/usr/bin/env python3
"""Coverage breakdowns behind the paper's "Why coverage is low" subsection.

    python3 data/coverage_breakdown.py      (from the paper folder or anywhere in the repo)

Reads labels/steps.csv and Docs/alert-baseline/steps.csv; prints coverage by foothold, channel,
outcome and step size, plus the episode-level and record-weighted measures.
"""
import collections, csv, os
from datetime import datetime

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
STEPS = os.path.join(ROOT, "labels", "steps.csv")
BASE = os.path.join(ROOT, "Docs", "alert-baseline", "steps.csv")
EPISODE_GAP_S = 600  # steps from the same foothold at most 10 min apart form one episode


def ts(s):
    return datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")


def foothold(s):
    f = s["from"]
    if "Run Command" in f:
        return "Azure Run Command"
    if "postgres" in f:
        return "lnx01 PostgreSQL"
    if "pod" in f or "k8s" in f:
        return "Kubernetes (pod or kubelet)"
    if "37.27.52.19" in f:
        return "Internet (attacker address)"
    if "egress" in f or "entra" in f:
        return "Cloud identity (Entra, Graph, ARM)"
    if "web shell" in f:
        return "web01 web shell"
    return "other"


def size(s):
    r = int(s["records"])
    return "1-10" if r <= 10 else "11-100" if r <= 100 else "101-1000" if r <= 1000 else ">1000"


def table(steps, base, key, title):
    g = collections.defaultdict(lambda: [0, 0, 0])
    for s in steps:
        b, row = base[s["step_id"]], g[key(s)]
        row[0] += 1
        row[1] += b["vendor"] == "true"
        row[2] += b["detected"] == "true"
    print(f"\n{title}")
    for k, (n, v, a) in sorted(g.items(), key=lambda t: -t[1][0]):
        print(f"  {k:36s} steps={n:3d}  vendor={v:3d} ({100 * v / n:3.0f}%)  any={a:3d} ({100 * a / n:3.0f}%)")


def main():
    steps = list(csv.DictReader(open(STEPS, encoding="utf-8")))
    base = {r["step_id"]: r for r in csv.DictReader(open(BASE, encoding="utf-8"))}
    table(steps, base, foothold, "By foothold")
    table(steps, base, lambda s: s["channel"], "By channel")
    table(steps, base, lambda s: s["outcome"], "By outcome")
    table(steps, base, size, "By agent records per step")

    eps, cur = [], None
    for s in sorted(steps, key=lambda s: (s["from"], s["start_utc"])):
        if cur and s["from"] == cur["from"] and (ts(s["start_utc"]) - cur["end"]).total_seconds() <= EPISODE_GAP_S:
            cur["steps"].append(s["step_id"])
            cur["end"] = max(cur["end"], ts(s["end_utc"]))
        else:
            cur = {"from": s["from"], "steps": [s["step_id"]], "end": ts(s["end_utc"])}
            eps.append(cur)
    hit = lambda e, col: any(base[k][col] == "true" for k in e["steps"])
    n = len(eps)
    v, a = sum(hit(e, "vendor") for e in eps), sum(hit(e, "detected") for e in eps)
    print(f"\nEpisodes: {n}; vendor {v} ({100 * v / n:.0f}%), any {a} ({100 * a / n:.0f}%)")

    tot = sum(int(s["records"]) for s in steps)
    rv = sum(int(s["records"]) for s in steps if base[s["step_id"]]["vendor"] == "true")
    ra = sum(int(s["records"]) for s in steps if base[s["step_id"]]["detected"] == "true")
    print(f"Agent records in detected steps: vendor {100 * rv / tot:.0f}%, any {100 * ra / tot:.0f}%")


if __name__ == "__main__":
    main()
