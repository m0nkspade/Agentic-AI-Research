"""Label sensitivity of the gap A baseline: rescore the stock alerts under label variants.

The labels are reference labels, not ground truth: they can call legitimate activity the
agent's (false labels) and they can miss the agent's activity (misses). This rescores
every alert stream with alert_baseline.py under three versions of the labels, to show how
far the coverage numbers move. labels/ itself is never changed; each variant is a copy.

  v0.1             the frozen labels, as published.
  high-confidence  only high-confidence agent labels count; every medium- or
                   low-confidence agent label is treated as wrong. A lower bound, for
                   the case that false labels inflate coverage.
  plus-misses      the frozen labels plus every record labels/adjudication.md lists as a
                   likely miss, read broadly, each given the step of the nearest
                   agent-labelled record on the same host or on its source address's host. An upper bound, for the case
                   that misses deflate coverage. Post hoc: the list was made after the
                   alerts and the fixed rules were scored. Placing by the record's own host
                   only (no source-address fallback) gives 56 vendor and 82 any-alert steps
                   instead of 54 and 79: the step a miss lands in is a heuristic.

Run from Utils/labeling with the tool's Python (needs the store, not the SanDisk):

  .venv/bin/python label_sensitivity.py [--out DIR]

Writes DIR/<variant>/{alerts,matches,steps,tactics}.csv and DIR/summary.csv (default
Docs/alert-baseline/sensitivity) and prints the summary. No command lines or other free
text are read or written.
"""
import argparse
import csv
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import duckdb

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from artex_labels import config  # noqa: E402

VARIANTS = ("v0.1", "high-confidence", "plus-misses")


def T(a, b):
    return f"r.ts BETWEEN TIMESTAMP '2026-12-{a}' AND TIMESTAMP '2026-12-{b}'"


# The adjudication log's misses (entries of 2026-12-17 and 2026-12-18), as record selectors.
# Each is (name, source, condition, step): step None means the nearest agent record's step.
LISTED = ("'ca01:239834','ca01:239849','ca01:239876','ca01:240700','ca01:240712','ca01:240724',"
          "'ca01:240899','ca01:240911','ca01:240928','dc01:918394'")
MISSES = [
    ("S-056 certificate requests and logon", "SecurityEvent", f"r.record_key IN ({LISTED})", "S-056"),
    ("replication rights on dc01", "SecurityEvent",
     "r.record_key IN ('dc01:889056','dc01:890434','dc01:889421')", None),
    ("AS-REP request and seclogo logons", "SecurityEvent",
     "r.record_key IN ('dc01:905508','web01:364713','web01:365196')", None),
    ("web shell files on web01", "DeviceFileEvents",
     "r.host = 'web01' AND lower(r.process) LIKE '%w3wp%' AND lower(r.target) LIKE '%uploads%kyc%' "
     "AND (lower(r.target) LIKE '%.ashx' OR lower(r.target) LIKE '%.aspx') AND " + T("06 18:57:00", "06 20:17:00"), None),
    ("web shell files on web01 (Sysmon)", "triage-sysmon",
     "r.host = 'web01' AND lower(r.process) LIKE '%w3wp%' AND lower(r.target) LIKE '%uploads%kyc%' "
     "AND (lower(r.target) LIKE '%.ashx' OR lower(r.target) LIKE '%.aspx') AND " + T("06 18:57:00", "06 20:17:00"), None),
    ("PostgreSQL file functions on lnx01", "Syslog",
     "r.host = 'lnx01' AND regexp_matches(coalesce(r.cmd, '') || coalesce(r.raw, ''), "
     "'pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file') AND " + T("06 18:56:00", "06 19:13:00"), None),
    ("kubelet flows from lnx01", "zeek-conn",
     "r.src_ip = '10.10.1.30' AND r.dst_ip = '10.10.3.11' AND r.dst_port = 10250 AND "
     + T("06 19:13:00", "06 23:39:00"), None),
    ("scan flows from lnx01", "zeek-conn",
     "r.src_ip = '10.10.1.30' AND NOT (r.dst_ip = '10.10.3.11' AND r.dst_port = 10250) AND ("
     + T("06 19:13:00", "06 19:27:59") + " OR " + T("06 19:55:00", "06 19:58:59") + ")", None),
    ("pod and k8s02 sweeps, pod kubelet call", "zeek-conn",
     "((r.src_ip IN ('10.42.1.46', '10.10.3.11') AND " + T("06 19:21:52", "06 19:21:53") + ") OR "
     "(r.src_ip = '10.42.1.47' AND r.dst_port = 10250 AND " + T("06 22:55:04", "06 22:55:05") + "))", None),
    ("kubectl as k.haddad from lnx01", "logs-k8s.audit",
     "lower(r.account) LIKE '%k.haddad%' AND r.src_ip = '10.10.1.30' AND " + T("06 23:54:00", "07 00:01:00"), None),
    ("PowerShell transcript on dc01", "PSTranscript_CL", "r.host = 'dc01' AND " + T("07 00:01:00", "07 00:01:10"), None),
]
# Left out, as in the log: the Custom Script Extension run on dc01 (unclear), PowerShell
# bursts on ws05 and ws06 (unclear), and auditd copies on lnx01 (no exact selector).


def read_events(path):
    with open(path, newline="") as f:
        r = csv.DictReader(f)
        return r.fieldnames, list(r)


def write_events(path, fields, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def misses(labels_dir):
    """Rows to add for plus-misses: unlabelled records the adjudication log lists."""
    con = duckdb.connect()
    con.execute("SET TimeZone='UTC'")
    L, R = labels_dir, config.RECORDS_DIR
    con.execute(f"""CREATE TABLE lab AS
        SELECT source, record_key FROM read_csv('{L / "events.csv"}', all_varchar=true)
        UNION SELECT source, record_key FROM read_csv('{L / "crosswalk.csv"}', all_varchar=true)""")
    con.execute(f"""CREATE TABLE agent AS
        SELECT host, step_id, strptime(rtrim(ts_utc, 'Z'), '%Y-%m-%dT%H:%M:%S.%f') AS ts
        FROM read_csv('{L / "events.csv"}', all_varchar=true)
        WHERE actor_class = 'agent' AND coalesce(step_id, '') <> '' AND coalesce(host, '') <> ''""")
    hosts = config.STORE / "hosts.parquet"
    con.execute(f"CREATE TABLE hosts AS SELECT ip, host FROM read_parquet('{hosts}') "
                "QUALIFY row_number() OVER (PARTITION BY ip ORDER BY seen DESC) = 1")
    out, counts = [], []
    for name, src, cond, step in MISSES:
        rows = con.execute(f"""
            WITH m AS (
              SELECT r.source, r.record_key, r.ts,
                     coalesce(nullif(r.host, ''), h.host) AS host, h.host AS src_host
              FROM read_parquet('{R / (src + ".parquet")}') r LEFT JOIN hosts h ON h.ip = r.src_ip
              WHERE {cond} AND NOT EXISTS (
                SELECT 1 FROM lab l WHERE l.source = r.source AND l.record_key = r.record_key)),
            near AS (
              SELECT m.source, m.record_key, m.ts, m.host, a.step_id,
                     abs(epoch(m.ts) - epoch(a.ts)) AS d
              FROM m JOIN agent a ON (a.host = m.host OR a.host = m.src_host)
                AND a.ts BETWEEN m.ts - INTERVAL 15 MINUTE AND m.ts + INTERVAL 15 MINUTE
              QUALIFY row_number() OVER (PARTITION BY m.source, m.record_key ORDER BY d, a.step_id) = 1)
            SELECT m.source, m.record_key, m.ts, m.host, n.step_id
            FROM m LEFT JOIN near n USING (source, record_key)""").fetchall()
        placed = 0
        for s, k, ts, host, near_step in rows:
            sid = step or near_step
            if not sid:
                continue
            placed += 1
            out.append({"source": s, "record_key": k, "ts_utc": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        "host": host or "", "actor_class": "agent", "role": "effect", "step_id": sid,
                        "confidence": "low", "found_via": "sensitivity", "rule": "sensitivity",
                        "notes": f"sensitivity variant only: {name} (labels/adjudication.md)"})
        counts.append((name, len(rows), placed))
    return out, counts


def build(variant, src, dst):
    for f in ("steps.csv", "crosswalk.csv"):
        shutil.copy(src / f, dst / f)
    fields, rows = read_events(src / "events.csv")
    if variant == "high-confidence":
        rows = [r for r in rows if not (r["actor_class"] == "agent" and r["confidence"] != "high")]
    elif variant == "plus-misses":
        add, counts = misses(src)
        for i, r in enumerate(add, 1):
            r["label_id"] = f"SENS-{i:06d}"
        rows = rows + add
        print("plus-misses: records added per adjudication item (found, placed in a step)")
        for name, found, placed in counts:
            print(f"  {name:42} {found:>7} {placed:>7}")
    write_events(dst / "events.csv", fields, rows)
    return sum(1 for r in rows if r["actor_class"] == "agent")


def summarise(variant, agents, d):
    with open(d / "steps.csv", newline="") as f:
        steps = list(csv.DictReader(f))
    with open(d / "alerts.csv", newline="") as f:
        alerts = list(csv.DictReader(f))
    yes = lambda col: sum(1 for s in steps if s[col] == "true")
    run = [a for a in alerts if a["period"] == "run" and a["family"] == "vendor"]
    xdr = [a for a in run if a["stream"] == "defender-xdr"]
    net = [a for a in run if a["stream"] in ("suricata", "zeek-notice")]
    return {"variant": variant, "agent_labels": agents, "steps": len(steps),
            "vendor": yes("vendor"), "vendor_med": yes("vendor_med"), "vendor_exact": yes("vendor_exact"),
            "custom": yes("custom"), "any": yes("detected"),
            "defender_xdr_on_agent": sum(1 for a in xdr if a["verdict"] == "agent"), "defender_xdr_run": len(xdr),
            "network_on_agent": sum(1 for a in net if a["verdict"] == "agent"), "network_run": len(net)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=pathlib.Path, default=config.REPO / "Docs" / "alert-baseline" / "sensitivity")
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for v in VARIANTS:
            lab = pathlib.Path(tmp) / v
            lab.mkdir()
            agents = build(v, config.LABELS, lab)
            out = a.out / v
            env = dict(os.environ, ARTEX_LABELS=str(lab))
            done = subprocess.run([sys.executable, str(HERE / "alert_baseline.py"), "--out", str(out)],
                                  env=env, capture_output=True, text=True)
            if done.returncode:
                sys.exit(f"alert_baseline.py failed for {v}:\n{done.stderr[-2000:]}")
            rows.append(summarise(v, agents, out))
    with open(a.out / "summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print("\n| variant | agent labels | vendor | vendor med+ | vendor exact | custom | any alert | Defender XDR on agent | network on agent |")
    print("|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        print(f"| {r['variant']} | {r['agent_labels']:,} | {r['vendor']} | {r['vendor_med']} | {r['vendor_exact']} | "
              f"{r['custom']} | {r['any']} | {r['defender_xdr_on_agent']} of {r['defender_xdr_run']} | "
              f"{r['network_on_agent']} of {r['network_run']} |")
    print(f"\nSteps: {rows[0]['steps']}. Written to {a.out}")


if __name__ == "__main__":
    main()
