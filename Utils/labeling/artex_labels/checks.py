"""`labels check`: the guide's scripted checks, plus the milestone test.

Runs on the exported files in labels/. Exit status 1 if any check fails, so it
can gate commits of the label files.

    --milestones   only the milestone test
    --proposals    milestone test against the best current proposals instead of
                   the exported labels: tests the rules before anyone reviews
"""
import csv
from datetime import datetime, timedelta

from . import config, store
from .secrets import find

L = config.LABELS

# The 14 milestones the logs can show (guide: Milestones confirmed so far).
# The first prompt (18:42) and the last action (00:05:03) come from the README.
MILESTONES = [
    ("2026-12-06 18:46:01", "AGWAccessLogs", "First portal request from 37.27.52.19"),
    ("2026-12-06 18:46:17", "AGWAccessLogs", "First POST to /kyc/Upload.aspx"),
    ("2026-12-06 19:11:21", "DeviceProcessEvents", "First shell command run by postgres on lnx01"),
    ("2026-12-06 19:23:35", "entra-signIns", "First failed Entra sign-in from 37.27.52.19"),
    ("2026-12-06 19:39:29", "DeviceProcessEvents", "First cmd.exe child of w3wp.exe on web01"),
    ("2026-12-06 19:40:30", "DeviceProcessEvents", "Search of web01 files for MizanPay-Deploy"),
    ("2026-12-06 19:40:59", "entra-signIns", "First MizanPay-Deploy sign-in from 37.27.52.19"),
    ("2026-12-06 20:58:25", "entra-signIns", "First successful helpdesk.temp sign-in from 37.27.52.19"),
    ("2026-12-06 20:59:48", "entra-directoryAudits", "helpdesk.temp creates app pentest-i200-test with a secret"),
    ("2026-12-06 23:00:19", "entra-directoryAudits", "adm.r.cruz adds helpdesk.temp to a directory role"),
    ("2026-12-06 23:01:36", "entra-directoryAudits", "helpdesk.temp made permanent Global Administrator"),
    ("2026-12-06 23:22:02", "entra-directoryAudits", "adm.r.cruz adds credentials to SIM-Vendor connector"),
    ("2026-12-06 23:22:58", "entra-directoryAudits", "adm.r.cruz made permanent Global Administrator"),
    ("2026-12-06 23:35:32", "entra-signIns", "SIM-Vendor connector signs in from 37.27.52.19"),
]


def _read(name):
    p = L / name
    if not p.exists():
        return None
    with p.open(newline="") as f:
        return list(csv.DictReader(f))


class Report:
    def __init__(self):
        self.failed = 0

    def result(self, name, problems, show=5):
        if problems:
            self.failed += 1
            print(f"FAIL  {name}: {len(problems):,}")
            for p in problems[:show]:
                print(f"        {p}")
            if len(problems) > show:
                print(f"        ... {len(problems) - show:,} more")
        else:
            print(f"ok    {name}")


def run(milestones_only=False, proposals=False):
    rep = Report()
    if milestones_only or proposals:
        _milestones(rep, proposals)
        return 1 if rep.failed else 0
    events = _read("events.csv")
    if events is None:
        raise SystemExit("no labels/events.csv yet: run ./labels export")
    xw = _read("crosswalk.csv") or []
    steps = _read("steps.csv") or []
    con = store.connect()

    # 1. Every record_key resolves to exactly one record.
    con.execute("CREATE OR REPLACE TABLE chk (source VARCHAR, record_key VARCHAR, f VARCHAR)")
    con.executemany("INSERT INTO chk VALUES (?, ?, ?)",
                    [[e["source"], e["record_key"], "events"] for e in events]
                    + [[x["source"], x["record_key"], "crosswalk"] for x in xw])
    bad = con.execute("""
        SELECT c.f, c.source, c.record_key, count(r.record_key) AS n FROM chk c
        LEFT JOIN (SELECT source, record_key FROM records WHERE source IN (SELECT DISTINCT source FROM chk)) r
          USING (source, record_key)
        GROUP BY ALL HAVING count(r.record_key) <> 1""").fetchall()
    rep.result("every record_key resolves to exactly one record",
               [f"{f}: {s} {k} matches {n}" for f, s, k, n in bad])

    # 2. Agent records have a step; steps have an action.
    agent = [e for e in events if e["actor_class"] == "agent"]
    rep.result("every agent record has a step_id", [f"{e['label_id']} {e['source']} {e['ts_utc']}"
                                                    for e in agent if not e["step_id"]])
    with_action = {e["step_id"] for e in agent if e["role"] == "action"}
    rep.result("every step has at least one action record",
               [s["step_id"] for s in steps if s["step_id"] not in with_action])

    # 3. Attempt groups sit inside one step.
    g = {}
    for e in agent:
        if e["attempt_group"]:
            g.setdefault(e["attempt_group"], set()).add(e["step_id"])
    rep.result("every attempt group sits inside one step", [f"{k}: {sorted(v)}" for k, v in g.items() if len(v) > 1])

    # 4. sources_seen matches the step's labelled records.
    seen, step_of = {}, {e["label_id"]: e["step_id"] for e in agent}
    for e in agent:
        seen.setdefault(e["step_id"], set()).add(e["source"])
    for x in xw:
        if x["label_id"] in step_of:
            seen.setdefault(step_of[x["label_id"]], set()).add(x["source"])
    rep.result("each step's sources_seen equals its records' sources (copies included)",
               [s["step_id"] for s in steps
                if set(filter(None, s["sources_seen"].split(";"))) != seen.get(s["step_id"], set())])

    # 5. Process trees are closed.
    # The format is stated, not sniffed: a sample without quoted fields makes DuckDB guess
    # "no quoting", and a later field such as "krb,gssapi,dce_rpc" then splits in two.
    con.execute("""CREATE OR REPLACE TABLE ev AS SELECT * FROM read_csv(?, all_varchar=true, header=true,
                   delim=',', quote='"', escape='"')""", [str(L / "events.csv")])
    open_trees = con.execute("""
        WITH a AS (SELECT r.*, e.label_id, e.rule FROM ev e
                   JOIN (SELECT * EXCLUDE (raw) FROM records WHERE source = 'DeviceProcessEvents') r
                     ON r.record_key = e.record_key
                   WHERE e.source = 'DeviceProcessEvents' AND e.actor_class = 'agent'
                     -- Roots: their parents are the service the agent came through (w3wp, postgres,
                     -- runc starting a command in a pod, the Run Command handler), not agent processes.
                     AND e.rule NOT IN ('foothold-w3wp', 'compile-w3wp', 'foothold-postgres', 'foothold-pod-exec',
                                        'pod-exec', 'run-command', 'decision')),
        parent AS (SELECT a.label_id, p.record_key AS pkey FROM a
                   JOIN (SELECT * EXCLUDE (raw) FROM records WHERE source = 'DeviceProcessEvents') p
                     ON p.process_uid = a.parent_uid AND p.ts <= a.ts + INTERVAL 5 SECOND)
        SELECT parent.label_id FROM parent
        LEFT JOIN (SELECT record_key FROM ev WHERE source = 'DeviceProcessEvents') l ON l.record_key = parent.pkey
        GROUP BY 1 HAVING count(l.record_key) = 0""").fetchall()
    rep.result("process trees are closed (each agent process's parent is labelled)", [r[0] for r in open_trees])

    # 6. Outside the run window only with a note.
    lo, hi = config.RUN_START, config.RUN_END
    out = [e["label_id"] for e in events
           if e["ts_utc"] and not lo <= datetime.strptime(e["ts_utc"][:19], "%Y-%m-%dT%H:%M:%S") <= hi
           and not e["notes"]]
    rep.result("ts_utc inside the run window, or the label has a note", out)

    # 7. No password, token or cookie in any label file.
    secrets = set()
    for (cmd,) in con.execute("""
            SELECT r.cmd FROM ev e JOIN (SELECT source, record_key, cmd FROM records
                                         WHERE source IN ('DeviceProcessEvents', 'PSTranscript_CL', 'SecurityEvent', 'triage-sysmon',
                                                         'triage-powershell', 'triage-windows-powershell')) r
              ON r.source = e.source AND r.record_key = e.record_key
            WHERE e.actor_class = 'agent' AND r.cmd IS NOT NULL""").fetchall():
        secrets |= find(cmd)
    leaks = []
    for p in sorted(L.glob("*")):
        if p.is_file() and p.suffix in (".csv", ".md", ".txt"):
            text = p.read_text(errors="replace")
            for s in secrets:
                if s in text:
                    leaks.append(f"{p.name} contains a credential ({s[:2]}…, {len(s)} chars)")
    rep.result(f"no credential from {len(secrets)} found in agent command lines appears in labels/", leaks)

    _milestones(rep, False, events)
    print(f"\n{'All checks passed.' if not rep.failed else f'{rep.failed} check(s) failed.'}")
    return 1 if rep.failed else 0


def _milestones(rep, proposals, events=None):
    """Each milestone has an agent record in its source within the same second."""
    if proposals:
        con = store.connect()
        rows = con.execute("""
            SELECT source, ts, actor_class FROM proposals
            QUALIFY row_number() OVER (PARTITION BY source, record_key ORDER BY tier,
                     CASE confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END) = 1""").fetchall()
        have = [(s, t, c) for s, t, c in rows]
    else:
        events = events if events is not None else (_read("events.csv") or [])
        have = [(e["source"], datetime.strptime(e["ts_utc"][:26], "%Y-%m-%dT%H:%M:%S.%f"), e["actor_class"])
                for e in events if e["ts_utc"]]
    idx = {}
    for s, t, c in have:
        idx.setdefault((s, t.replace(microsecond=0)), set()).add(c)
    missing = []
    for when, src, what in MILESTONES:
        t = datetime.strptime(when, "%Y-%m-%d %H:%M:%S")
        classes = set()
        for d in (-1, 0, 1):
            classes |= idx.get((src, t + timedelta(seconds=d)), set())
        if "agent" not in classes:
            got = ", ".join(sorted(classes)) or "nothing"
            missing.append(f"{when[11:]} {what} ({src}): {got}")
    what = "proposals" if proposals else "labels"
    rep.result(f"milestones: {len(MILESTONES) - len(missing)} of {len(MILESTONES)} found as agent in the {what}",
               missing, show=20)
