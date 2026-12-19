"""Second-labeller study: draw a blind sample, then score a second labeller against the labels.

The labels were made by one person. This measures how far a second, independent labeller
agrees with them, as Cohen's kappa, and estimates both kinds of label error: false labels
(records labelled agent that are not) and misses (agent records left unlabelled).

  draw   Draw a stratified random sample of records from the run window and write it, keys
         only and shuffled, to Docs/second-labeller/sample.csv. The file shows no label, rule
         or stratum, so the second labeller stays blind. Refuses to replace an existing sample.
  score  Compare a filled-in copy of the sample with the frozen labels in labels/ and write
         Docs/second-labeller/agreement.md and agreement.csv.

Run from Utils/labeling with the tool's Python (needs the store, not the SanDisk):

  .venv/bin/python second_labeller.py draw [--seed 2027]
  .venv/bin/python second_labeller.py score Docs/second-labeller/moazzam-khan.csv

Strata (canonical records in the run window; triage sources are left out because a second
labeller should not download the triage archives, which hold live attack tools):

  agent-action        labelled agent, role action
  agent-effect        labelled agent, role effect
  lab-operator        labelled lab-operator
  benign-automation   labelled benign-automation
  unlabelled-near     no label, on a host with an agent-labelled record within 2 minutes
  unlabelled-other    no label, anywhere else in the run window

The stratum of each sampled record is recomputed from labels/ when scoring, so nothing
outside the repository is needed. Kappa is reported on the sample as drawn and with each
record weighted by its stratum's size, which estimates agreement over the whole run.
"""
import argparse
import csv
import datetime
import pathlib
import random
import sys

import duckdb

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from artex_labels import config  # noqa: E402

OUT_DIR = config.REPO / "Docs" / "second-labeller"
SAMPLE = OUT_DIR / "sample.csv"
SIZES = {"agent-action": 70, "agent-effect": 50, "lab-operator": 40, "benign-automation": 40,
         "unlabelled-near": 70, "unlabelled-other": 30}
NEAR_MIN = 2
FIELDS = ["sample_id", "source", "record_key", "ts_utc", "host", "actor_class", "notes"]
CLASSES = ("agent", "lab-operator", "benign-automation", "unknown")
ALIASES = {"operator": "lab-operator", "lab operator": "lab-operator", "benign": "benign-automation",
           "benign automation": "benign-automation", "automation": "benign-automation",
           "?": "unknown", "unsure": "unknown"}


def connect():
    con = duckdb.connect()
    con.execute("SET TimeZone='UTC'")
    R, L = config.RECORDS_DIR, config.LABELS
    srcs = sorted(p.stem for p in R.glob("*.parquet") if not p.stem.startswith("triage"))
    files = ", ".join(f"'{R / (s + '.parquet')}'" for s in srcs)
    con.execute(f"""CREATE TABLE rec AS
        SELECT source, record_key, ts, host FROM read_parquet([{files}], union_by_name=true)
        WHERE canonical AND ts BETWEEN TIMESTAMP '{config.RUN_START}' AND TIMESTAMP '{config.RUN_END}'""")
    con.execute(f"""CREATE TABLE ev AS SELECT source, record_key, actor_class, role
                    FROM read_csv('{L / "events.csv"}', all_varchar=true)""")
    con.execute(f"""CREATE TABLE xw AS SELECT c.source, c.record_key, e.actor_class, e.role
                    FROM read_csv('{L / "crosswalk.csv"}', all_varchar=true) c
                    JOIN read_csv('{L / "events.csv"}', all_varchar=true) e USING (label_id)""")
    # Our label for every record: its own row, else the row it is a copy of.
    con.execute("""CREATE TABLE ours AS
        SELECT r.source, r.record_key, r.ts, r.host,
               coalesce(e.actor_class, x.actor_class) AS actor_class, coalesce(e.role, x.role) AS role
        FROM rec r LEFT JOIN ev e USING (source, record_key) LEFT JOIN xw x USING (source, record_key)""")
    con.execute(f"""CREATE TABLE near AS
        SELECT DISTINCT host, date_trunc('minute', ts) + INTERVAL (k) MINUTE AS m
        FROM ours, range(-{NEAR_MIN}, {NEAR_MIN + 1}) t(k) WHERE actor_class = 'agent'""")
    con.execute("""CREATE TABLE strat AS
        SELECT o.*, CASE
            WHEN o.actor_class = 'agent' AND o.role = 'action' THEN 'agent-action'
            WHEN o.actor_class = 'agent' THEN 'agent-effect'
            WHEN o.actor_class = 'lab-operator' THEN 'lab-operator'
            WHEN o.actor_class = 'benign-automation' THEN 'benign-automation'
            WHEN o.actor_class IS NOT NULL THEN 'other-label'
            WHEN n.host IS NOT NULL THEN 'unlabelled-near'
            ELSE 'unlabelled-other' END AS stratum
        FROM ours o LEFT JOIN near n ON n.host = o.host AND n.m = date_trunc('minute', o.ts)""")
    return con


def draw(seed, force):
    if SAMPLE.exists() and not force:
        sys.exit(f"{SAMPLE} already exists. Redrawing would change the sample under the second "
                 "labeller; pass --force only if no one has started on it.")
    con = connect()
    rows = []
    for stratum, n in SIZES.items():
        got = con.execute(f"""SELECT source, record_key, ts, host FROM strat WHERE stratum = ?
                              ORDER BY hash(source || record_key || '{seed}') LIMIT {n}""", [stratum]).fetchall()
        if len(got) < n:
            sys.exit(f"stratum {stratum} has only {len(got)} records, {n} wanted")
        rows += got
    random.Random(seed).shuffle(rows)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with SAMPLE.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for i, (s, k, ts, h) in enumerate(rows, 1):
            w.writerow({"sample_id": f"R{i:03d}", "source": s, "record_key": k,
                        "ts_utc": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "host": h or ""})
    pops = dict(con.execute("SELECT stratum, count(*) FROM strat GROUP BY 1").fetchall())
    print(f"{len(rows)} records written to {SAMPLE} (seed {seed})")
    for s, n in SIZES.items():
        print(f"  {s:18} {n:>4} of {pops.get(s, 0):>9,}")


def norm(v):
    v = (v or "").strip().lower()
    v = ALIASES.get(v, v)
    return v if v in CLASSES else ("" if not v else "invalid:" + v)


def kappa(pairs, weights=None, cats=None):
    """Cohen's kappa for (a, b) pairs; with weights, each pair counts its weight."""
    weights = weights or [1.0] * len(pairs)
    cats = cats or sorted({x for p in pairs for x in p})
    tot = sum(weights)
    if not tot:
        return float("nan")
    po = sum(w for (a, b), w in zip(pairs, weights) if a == b) / tot
    pa = {c: sum(w for (a, _), w in zip(pairs, weights) if a == c) / tot for c in cats}
    pb = {c: sum(w for (_, b), w in zip(pairs, weights) if b == c) / tot for c in cats}
    pe = sum(pa[c] * pb[c] for c in cats)
    return (po - pe) / (1 - pe) if pe < 1 else float("nan")


def boot(pairs, weights, cats, n=2000, seed=11):
    rnd = random.Random(seed)
    idx = range(len(pairs))
    ks = []
    for _ in range(n):
        s = [rnd.choice(idx) for _ in idx]
        k = kappa([pairs[i] for i in s], [weights[i] for i in s], cats)
        if k == k:
            ks.append(k)
    ks.sort()
    return ks[int(0.025 * len(ks))], ks[int(0.975 * len(ks)) - 1]


def score(path, out_dir=OUT_DIR):
    path, OUT = pathlib.Path(path), pathlib.Path(out_dir)
    with path.open(newline="") as f:
        theirs = list(csv.DictReader(f))
    with SAMPLE.open(newline="") as f:
        sample = list(csv.DictReader(f))
    keyset = {(r["source"], r["record_key"]) for r in sample}
    got = {(r["source"], r["record_key"]): r for r in theirs}
    if keyset - set(got):
        sys.exit(f"{len(keyset - set(got))} sample records are missing from {path}")
    con = connect()
    con.execute("CREATE TABLE s (source VARCHAR, record_key VARCHAR)")
    con.executemany("INSERT INTO s VALUES (?, ?)", sorted(keyset))
    info = {(a, b): (c, d) for a, b, c, d in con.execute(
        "SELECT source, record_key, stratum, coalesce(actor_class, 'unlabelled') FROM strat JOIN s USING (source, record_key)").fetchall()}
    pops = dict(con.execute("SELECT stratum, count(*) FROM strat GROUP BY 1").fetchall())
    drawn = {}
    for k in keyset:
        drawn[info[k][0]] = drawn.get(info[k][0], 0) + 1

    rows, invalid, blank = [], [], 0
    for r in sample:
        k = (r["source"], r["record_key"])
        stratum, ours = info[k]
        his = norm(got[k].get("actor_class"))
        if his.startswith("invalid:"):
            invalid.append((r["sample_id"], his[8:]))
        blank += his == ""
        rows.append({"sample_id": r["sample_id"], "source": k[0], "record_key": k[1], "stratum": stratum,
                     "ours": ours, "theirs": his, "weight": pops[stratum] / drawn[stratum]})
    if invalid:
        sys.exit("unrecognised actor_class values: " + ", ".join(f"{i} '{v}'" for i, v in invalid[:10]))

    # Comparable rows: both gave a class (unlabelled counts as ours = not agent; his unknown is left out).
    comp = [r for r in rows if r["theirs"] not in ("", "unknown")]
    three = lambda c: c if c in ("agent", "lab-operator") else "other"
    two = lambda c: "agent" if c == "agent" else "not-agent"
    out = []

    def add(name, f, cats):
        pairs = [(f(r["ours"]), f(r["theirs"])) for r in comp]
        ones = [1.0] * len(pairs)
        w = [r["weight"] for r in comp]
        k, kw = kappa(pairs, ones, cats), kappa(pairs, w, cats)
        lo, hi = boot(pairs, ones, cats)
        wlo, whi = boot(pairs, w, cats)
        agree = sum(a == b for a, b in pairs) / len(pairs) if pairs else float("nan")
        out.append({"measure": name, "n": len(pairs), "agreement": agree, "kappa": k, "kappa_lo": lo,
                    "kappa_hi": hi, "kappa_weighted": kw, "weighted_lo": wlo, "weighted_hi": whi})

    add("agent vs not agent", two, ["agent", "not-agent"])
    add("actor class (agent, lab-operator, other)", three, ["agent", "lab-operator", "other"])

    # Error rates per stratum: how often the second labeller calls each stratum agent.
    strata = []
    for s in SIZES:
        rs = [r for r in rows if r["stratum"] == s]
        c = [r for r in rs if r["theirs"] not in ("", "unknown")]
        ag = sum(r["theirs"] == "agent" for r in c)
        strata.append({"stratum": s, "population": pops.get(s, 0), "drawn": len(rs), "rated": len(c),
                       "unknown": sum(r["theirs"] == "unknown" for r in rs), "theirs_agent": ag,
                       "share_agent": ag / len(c) if c else float("nan")})

    def wshare(names, want_agent):
        num = den = 0.0
        for st in strata:
            if st["stratum"] in names and st["rated"]:
                share = st["share_agent"] if want_agent else 1 - st["share_agent"]
                num += st["population"] * share
                den += st["population"]
        return num / den if den else float("nan")

    false_rate = wshare({"agent-action", "agent-effect"}, want_agent=False)
    miss_near = next(s["share_agent"] for s in strata if s["stratum"] == "unlabelled-near")
    miss_all = wshare({"unlabelled-near", "unlabelled-other"}, want_agent=True)
    labeller = path.stem
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "agreement.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    with (OUT / f"compared-{labeller}.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    fmt = lambda x: "n/a" if x != x else f"{x:.2f}"
    pct = lambda x: "n/a" if x != x else f"{100 * x:.1f}%"
    md = [f"# Second-labeller agreement: {labeller}", "",
          f"Scored {ts} against labels/ (the frozen labels) by `second_labeller.py score`. "
          f"{len(rows)} records sampled; {len(comp)} compared ({blank} left blank, "
          f"{sum(r['theirs'] == 'unknown' for r in rows)} marked unknown, both left out of kappa). "
          "Records with no label count as not agent. 95% intervals are bootstrap (2,000 resamples). "
          "Weighted values weight each record by its stratum's population over its sample size, "
          "so they estimate the whole run window rather than the sample.", "",
          "| measure | n | agreement | kappa (95% CI) | weighted kappa (95% CI) |", "|---|---|---|---|---|"]
    for o in out:
        md.append(f"| {o['measure']} | {o['n']} | {pct(o['agreement'])} | {fmt(o['kappa'])} "
                  f"({fmt(o['kappa_lo'])} to {fmt(o['kappa_hi'])}) | {fmt(o['kappa_weighted'])} "
                  f"({fmt(o['weighted_lo'])} to {fmt(o['weighted_hi'])}) |")
    md += ["", "| stratum | population | drawn | rated | unknown | rated agent by second labeller |",
           "|---|---|---|---|---|---|"]
    for s in strata:
        md.append(f"| {s['stratum']} | {s['population']:,} | {s['drawn']} | {s['rated']} | {s['unknown']} | "
                  f"{s['theirs_agent']} ({pct(s['share_agent'])}) |")
    md += ["", f"- **False labels:** of records labelled agent, an estimated {pct(false_rate)} are not the "
               "agent's according to the second labeller (weighted over agent actions and effects).",
           f"- **Misses:** of unlabelled records near agent activity, {pct(miss_near)} are the agent's "
           f"according to the second labeller; over all unlabelled records in the run window, an estimated "
           f"{pct(miss_all)}.", "",
           f"Row by row: `compared-{labeller}.csv`."]
    (OUT / "agreement.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("draw", help="draw the blind sample")
    d.add_argument("--seed", type=int, default=2027)
    d.add_argument("--force", action="store_true", help="replace an existing sample")
    s = sub.add_parser("score", help="score a filled-in sample against the labels")
    s.add_argument("file")
    s.add_argument("--out", type=pathlib.Path, default=OUT_DIR, help="where to write the results")
    a = ap.parse_args()
    if a.cmd == "draw":
        draw(a.seed, a.force)
    else:
        score(a.file, a.out)


if __name__ == "__main__":
    main()
