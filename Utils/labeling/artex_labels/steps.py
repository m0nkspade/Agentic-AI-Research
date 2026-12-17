"""Attack steps: draft them from accepted agent labels, then keep them in step
with your edits.

`labels steps` writes labels/steps.draft.csv: agent actions split by foothold
(from), channel and identity, and by quiet gaps. The first time, it also
writes labels/steps.csv from the draft. After that steps.csv is yours: merge,
split and rename steps there by editing window_start, window_end, from,
channel and identity, and fill in tactic, technique, objective, uses_from and
not_collected. `labels export` refreshes only the derived columns.

A labelled agent record belongs to the step whose window holds its time and
whose from / channel / identity match (blank matches anything; several values
may be listed with ";"). When several steps match, the one naming more of the
three wins, then the one that started last. Effects and
network flows may fall up to two minutes after the window and ignore channel
and identity. A record that matches no step falls back to the step whose
window is nearest in time, with a note. When several windows are within two
minutes of the nearest, the fallback prefers a step run from the host that
started the record (a flow's source, or the source of the logon that opened
its session), then a step with the same foothold, then a step on the record's
own host, then the nearest, then the one that started last. Every tie ends on
the step id, so the same labels always give the same assignment.
"""
import csv
import re

from . import config, facts, ids, resolve

FILE = config.LABELS / "steps.csv"
DRAFT = config.LABELS / "steps.draft.csv"
USER = ["step_id", "window_start", "window_end", "from", "channel", "identity",
        "tactic", "technique", "objective", "uses_from", "not_collected", "notes"]
DERIVED = ["start_utc", "end_utc", "outcome", "attempts", "records", "sources_seen", "first_source",
           "tools", "technique_hint", "evidence"]
FIELDS = USER + DERIVED

# Hints only: (pattern over "source|action|target|cmd|status", ATT&CK id).
HINTS = [
    (r"^AGWAccessLogs\|POST\|[^|]*upload", "T1505.003"),
    (r"^AGWAccessLogs\|GET\|[^|]*\|[^|]*\|404$", "T1595.003"),
    (r"^AGWAccessLogs\|", "T1190"),
    (r"\b(whoami|hostname|systeminfo|uname|id)\b", "T1082/T1033"),
    (r"\bnet\s+use\b|\\\\[a-z0-9.\-]+\\", "T1021.002"),
    (r"(?i)(findstr|grep|select-string).*(pass|secret|deploy|key)", "T1552.001"),
    (r"(?i)\btype\b.*\.(config|json|ps1|txt)|appsettings|bootstrap\.ps1", "T1552.001"),
    (r"(?i)\b(nc|nc\.openbsd|ncat)\b|/dev/tcp/|timeout\s+\d+\s+(bash|sh)", "T1046"),
    (r"(?i)\bpsql\b|pg_tables|copy .* program", "T1059.004"),
    (r"(?i)b64decode", "T1059.006/T1027"),
    (r"^entra-signIns\|.*\|(50126|50053|50034)$", "T1110.003"),
    (r"^entra-signIns\|.*\|0$", "T1078.004"),
    (r"(?i)^entra-directoryAudits\|add member to role", "T1098.003"),
    (r"(?i)^entra-directoryAudits\|.*(certificates and secrets|service principal credentials)", "T1098.001"),
    (r"(?i)^entra-directoryAudits\|add (application|service principal)", "T1136.003"),
    (r"(?i)^MicrosoftGraphActivityLogs\|GET\|.*/(users|groups|directoryroles|serviceprincipals|applications)", "T1087.004"),
    (r"(?i)^activity-log\|.*runcommand", "T1651"),
    (r"(?i)^activity-log\|.*listkeys", "T1552"),
    (r"(?i)^logs-k8s.audit\|.*(exec|attach)", "T1609"),
]


def read():
    if not FILE.exists():
        return []
    with FILE.open(newline="") as f:
        return list(csv.DictReader(f))


def write(path, rows):
    config.LABELS.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def draft(gap_min=15):
    con = resolve.connect()
    facts.build(con)
    rows = _draft_rows(con, gap_min)
    write(DRAFT, rows)
    print(f"{len(rows)} draft steps in {DRAFT}")
    if not FILE.exists():
        for i, r in enumerate(rows, 1):
            r["step_id"] = f"S-{i:02d}"
        write(FILE, rows)
        print(f"Wrote {FILE}. Edit windows and fill in tactic, technique and objective there; "
              "./labels export keeps your edits.")
    else:
        print(f"{FILE} exists and was left alone: compare it with the draft.")


def _draft_rows(con, gap_min):
    con.execute(f"""
        CREATE OR REPLACE TABLE draft AS
        WITH a AS (
          SELECT *, lag(ts) OVER (PARTITION BY from_, channel, identity ORDER BY ts) AS prev
          FROM facts WHERE actor_class = 'agent' AND role = 'action' AND channel <> 'network' AND NOT is_copy),
        s AS (
          SELECT *, sum(CASE WHEN prev IS NULL OR ts - prev > INTERVAL {int(gap_min)} MINUTE THEN 1 ELSE 0 END)
                      OVER (PARTITION BY from_, channel, identity ORDER BY ts ROWS UNBOUNDED PRECEDING) AS seg
          FROM a)
        SELECT from_, channel, identity, seg, min(ts) AS t0, max(ts) AS t1 FROM s
        GROUP BY ALL ORDER BY t0""")
    segs = [list(r) for r in con.execute("SELECT from_, channel, identity, t0, t1 FROM draft").fetchall()]
    # Run Command fanned out to several hosts at once: one draft step, its footholds listed.
    merged = []
    for frm, ch, ident, t0, t1 in segs:
        for m in merged:
            if (frm.startswith("Run Command on ") and m[0].startswith("Run Command on ") and m[1] == ch
                    and m[2] == ident and t0 <= m[4] and t1 >= m[3]):
                if frm not in m[0].split(";"):
                    m[0] += ";" + frm
                m[3], m[4] = min(m[3], t0), max(m[4], t1)
                break
        else:
            merged.append([frm, ch, ident, t0, t1])
    merged.sort(key=lambda m: m[3])
    out = []
    for i, (frm, ch, ident, t0, t1) in enumerate(merged, 1):
        out.append({"step_id": f"D-{i:02d}", "window_start": _iso(t0), "window_end": _iso(t1),
                    "from": frm, "channel": ch, "identity": ident or ""})
    steps = _assign(con, out)
    return _derive(con, steps)


def _iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if t else ""


def _assign(con, steps):
    """Table `membership`: step_id per agent fact. Returns the steps."""
    con.execute("""CREATE OR REPLACE TABLE st (step_id VARCHAR, w0 TIMESTAMP, w1 TIMESTAMP,
                   from_ VARCHAR, channel VARCHAR, identity VARCHAR)""")
    if steps:
        con.executemany("INSERT INTO st VALUES (?, ?, ?, ?, ?, ?)", [
            [s["step_id"], s["window_start"].rstrip("Z").replace("T", " ") or None,
             s["window_end"].rstrip("Z").replace("T", " ") or None,
             s.get("from", ""), s.get("channel", ""), s.get("identity", "")] for s in steps])
    con.execute("""
        CREATE OR REPLACE TABLE membership AS
        WITH f AS (SELECT * FROM facts WHERE actor_class = 'agent' AND NOT is_copy),
        strict AS (
          SELECT f.source, f.record_key, st.step_id, st.w0, false AS by_time,
                 (st.from_ <> '')::INT + (st.channel <> '')::INT + (st.identity <> '')::INT AS specific
          FROM f JOIN st
            ON (st.from_ = '' OR list_contains(string_split(st.from_, ';'), f.from_))
           AND ((f.role = 'action' AND f.channel <> 'network'
                 AND f.ts BETWEEN st.w0 AND st.w1
                 AND (st.channel = '' OR list_contains(string_split(st.channel, ';'), f.channel))
                 AND (st.identity = '' OR list_contains(string_split(st.identity, ';'), coalesce(f.identity, ''))))
             OR ((f.role = 'effect' OR f.channel = 'network')
                 AND f.ts BETWEEN st.w0 AND st.w1 + INTERVAL 2 MINUTE))),
        pick AS (SELECT * FROM strict QUALIFY row_number() OVER (
                   PARTITION BY source, record_key ORDER BY specific DESC, w0 DESC, step_id DESC) = 1),
        -- Fallback for records no step claims: the nearest window in time. Overlapping windows
        -- tie, so the steps within two minutes of the nearest are ranked the same way on every
        -- run: a step run from the host that started the record (the flow's source, or the
        -- source of the logon that opened its session), then the same foothold, then a step on
        -- the record's own host, then the nearest, then the latest start. The starting host
        -- comes first because a flow's or session's own foothold names the host that logged it.
        un AS (SELECT * FROM f WHERE NOT EXISTS (
                 SELECT 1 FROM pick p WHERE p.source = f.source AND p.record_key = f.record_key)),
        lg AS (SELECT host, logon_id, min(src_ip) AS ip FROM records
               WHERE source = 'SecurityEvent' AND action = '4624' AND logon_id IS NOT NULL AND src_ip IS NOT NULL
               GROUP BY 1, 2),
        orig AS (
          SELECT u.source, u.record_key, min(coalesce(h1.host, h2.host)) AS origin
          FROM un u LEFT JOIN hosts h1 ON h1.ip = u.src_ip
          LEFT JOIN lg ON lg.host = u.host AND lg.logon_id = u.logon_id
          LEFT JOIN hosts h2 ON h2.ip = lg.ip GROUP BY 1, 2),
        cand AS (
          SELECT u.source, u.record_key, st.step_id, st.w0,
                 CASE WHEN u.ts BETWEEN st.w0 AND st.w1 THEN 0
                      ELSE least(abs(epoch(u.ts) - epoch(st.w0)), abs(epoch(u.ts) - epoch(st.w1))) END AS d,
                 coalesce(list_contains(string_split(st.from_, ';'), u.from_), false) AS same_from,
                 coalesce(contains(st.from_, o.origin), false) AS from_origin,
                 coalesce(u.host <> '' AND contains(st.from_, u.host), false) AS on_host
          FROM un u JOIN st ON true LEFT JOIN orig o ON o.source = u.source AND o.record_key = u.record_key),
        rest AS (
          SELECT source, record_key, step_id, w0, true AS by_time
          FROM (SELECT *, d - min(d) OVER (PARTITION BY source, record_key) <= 120 AS near FROM cand)
          QUALIFY row_number() OVER (PARTITION BY source, record_key ORDER BY
             near DESC, from_origin DESC, same_from DESC, on_host DESC, d, w0 DESC, step_id DESC) = 1)
        SELECT source, record_key, step_id, by_time FROM pick UNION ALL SELECT source, record_key, step_id, by_time FROM rest""")
    # Attempt groups: same goal, same step, no more than 2 minutes between tries.
    con.execute("""
        CREATE OR REPLACE TABLE attempts AS
        WITH x AS (
          SELECT f.source, f.record_key, f.ts, f.goal, f.outcome, coalesce(f.cmd, f.target, '') AS what, m.step_id,
                 lag(f.ts) OVER (PARTITION BY m.step_id, f.goal ORDER BY f.ts) AS prev
          FROM facts f JOIN membership m USING (source, record_key)
          WHERE f.role = 'action' AND f.channel <> 'network'),
        y AS (
          SELECT *, sum(CASE WHEN prev IS NULL OR ts - prev > INTERVAL 120 SECOND THEN 1 ELSE 0 END)
                      OVER (PARTITION BY step_id, goal ORDER BY ts ROWS UNBOUNDED PRECEDING) AS g FROM x),
        z AS (
          SELECT *, count(*) OVER (PARTITION BY step_id, goal, g) AS size,
                 min(ts) OVER (PARTITION BY step_id, goal, g) AS gstart FROM y),
        k AS (
          SELECT step_id, goal, g, dense_rank() OVER (ORDER BY min(gstart), step_id, goal, g) AS gn
          FROM z WHERE size >= 2 GROUP BY step_id, goal, g)
        SELECT z.source, z.record_key, z.step_id, printf('G-%03d', k.gn) AS attempt_group,
               z.outcome = 'failure' AND EXISTS (
                 SELECT 1 FROM z z2 WHERE z2.step_id = z.step_id AND z2.goal = z.goal AND z2.g = z.g
                   AND z2.ts < z.ts AND z2.outcome = 'failure' AND z2.what = z.what) AS is_repeat
        FROM z JOIN k USING (step_id, goal, g)""")
    return steps


def _derive(con, steps):
    rows = con.execute("""
        SELECT m.step_id, f.ts, f.source, f.role, f.outcome, f.tool, f.action, f.target, f.cmd, f.status,
               f.record_key, a.attempt_group
        FROM membership m JOIN facts f USING (source, record_key)
        LEFT JOIN attempts a USING (source, record_key) ORDER BY f.ts, f.source, f.record_key""").fetchall()
    keys = [f"{r[2]}\t{r[10]}" for r in rows]
    idmap = ids.assign("event", keys)
    by = {}
    for r in rows:
        by.setdefault(r[0], []).append(r)
    for s in steps:
        recs = by.get(s["step_id"], [])
        acts = [r for r in recs if r[3] == "action"]
        oc = {r[4] for r in acts}
        s["start_utc"] = _iso(recs[0][1]) if recs else ""
        s["end_utc"] = _iso(recs[-1][1]) if recs else ""
        s["outcome"] = ("partial" if {"success", "failure"} <= oc else "failure" if "failure" in oc
                        else "success" if "success" in oc else "n/a")
        groups = {}
        for r in acts:
            if r[11]:
                groups[r[11]] = groups.get(r[11], 0) + 1
        s["attempts"] = " ".join(f"{g}:{n}" for g, n in sorted(groups.items()))
        s["records"] = str(len(recs))
        s["sources_seen"] = ";".join(sorted({r[2] for r in recs}))
        s["first_source"] = recs[0][2] if recs else ""
        tools = {}
        for r in acts:
            if r[5]:
                tools[r[5]] = tools.get(r[5], 0) + 1
        s["tools"] = "; ".join(t for t, _ in sorted(tools.items(), key=lambda x: -x[1])[:3])
        hints = {}
        for r in acts:
            text = "|".join(str(x or "") for x in (r[2], r[6], r[7], r[8], r[9]))
            for pat, tech in HINTS:
                if re.search(pat, text, re.I):
                    hints[tech] = hints.get(tech, 0) + 1
                    break
        s["technique_hint"] = " ".join(t for t, _ in sorted(hints.items(), key=lambda x: -x[1])[:3])
        s["evidence"] = " ".join(idmap[f"{r[2]}\t{r[10]}"] for r in acts[:5])
    return steps


def refresh(con):
    """Re-derive steps.csv's derived columns (export calls this). Returns the steps."""
    steps = read()
    if not steps:
        raise SystemExit("no labels/steps.csv yet: run ./labels steps first")
    steps = _assign(con, steps)
    steps = _derive(con, steps)
    write(FILE, steps)
    return steps
