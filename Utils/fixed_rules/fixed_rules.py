"""Detector 2 for AIR-DS-2026-001: fixed rules written from published defender guidance.

Each rule is one file in rules/ (a flat, Sigma-style YAML subset, parsed below so no
YAML library is needed). Its `query` is DuckDB SQL over the store's normalised records
(Scripts/DATA/artex-store/records/*.parquet, one view per source, named as the source)
and the shared views set up in views(). A query returns one row per matching record:

    source, record_key   the record (as in the store)
    ts                   the record's time
    entity               what the alert is about (host, account, address ...)
    seen                 optional: when the rule could first have raised it (default ts)

Hits of one rule on one entity are grouped into an alert; a new alert starts after
GAP_S seconds without a hit. An alert is scored like the stock alerts in
Docs/alert-baseline.md: every hit is evidence naming its record exactly (tier `ref`),
from the moment it was seen, and matching, verdicts and the step table are computed by
Utils/labeling/alert_baseline.py's own load_labels() and match().

Run from the repo root with the labeling tool's Python (the store is git-ignored, so
from a worktree point ARTEX_STORE at the main checkout's copy):

  python Utils/fixed_rules/fixed_rules.py check            # parse rules, run them on
                                                            # records before the run only
  python Utils/fixed_rules/fixed_rules.py score [--out DIR] [--drop SOURCE ...]

`check` never reads labels and never reads a record from the run window: it is how the
rules were tested before they were frozen. `score` writes alerts.csv, matches.csv,
steps.csv, tactics.csv, rules.csv and log-sources.csv to DIR (default
Docs/fixed-rules) and prints the tables used in Docs/fixed-rules.md.

No command lines, script text or other free text from the records is written to any
output, so credentials in them cannot reach it.
"""
import argparse
import csv
import pathlib
import re
import sys
import time

import duckdb

HERE = pathlib.Path(__file__).resolve().parent
LABELING = HERE.parent / "labeling"
sys.path.insert(0, str(LABELING))
from artex_labels import config  # noqa: E402
import alert_baseline as ab      # noqa: E402

RULES_DIR = HERE / "rules"
GAP_S = 600          # hits of one rule on one entity more than this apart start a new alert
PROCESS_SOURCES = ["DeviceProcessEvents", "triage-sysmon", "SecurityEvent", "Syslog"]
SCRIPT_SOURCES = ["triage-powershell", "PSTranscript_CL", "triage-windows-powershell"]
# Script origins (4104 Path, 4103 ContextInfo, 400/800 HostApplication) that are the EDR's
# own code. Run Command's download folder is deliberately not here: it is an attack path.
VENDOR_PS = (r"\\packages\\plugins\\microsoft\.azure\.azuredefenderforservers\.|"
             r"\\windows defender advanced threat protection\\|\\windows defender\\platform\\")
REQUIRED = ["id", "title", "status", "references", "log_sources", "attack", "level", "logic", "query"]


# --- Rules --------------------------------------------------------------------
def parse_rule(path):
    """The YAML subset the rules use: `key: scalar`, `key: [a, b]` and `key: |` blocks."""
    rule, key, block = {}, None, None
    for line in path.read_text().splitlines():
        if block is not None:
            if line.startswith("  ") or not line.strip():
                block.append(line[2:])
                continue
            rule[key] = "\n".join(block).strip() + "\n"
            block = None
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^([a-z_]+):\s*(.*)$", line)
        if not m:
            raise ValueError(f"{path.name}: cannot parse line: {line!r}")
        key, val = m.group(1), m.group(2).strip()
        if val == "|":
            block = []
        elif val.startswith("["):
            rule[key] = [v.strip() for v in val.strip("[]").split(",") if v.strip()]
        else:
            rule[key] = val.strip("'\"")
    if block is not None:
        rule[key] = "\n".join(block).strip() + "\n"
    missing = [k for k in REQUIRED if k not in rule]
    if missing:
        raise ValueError(f"{path.name}: missing {missing}")
    if not path.stem.startswith(rule["id"]):
        raise ValueError(f"{path.name}: file name does not start with id {rule['id']}")
    return rule


def load_rules(only=None):
    rules = [parse_rule(p) for p in sorted(RULES_DIR.glob("*.yml"))]
    ids = [r["id"] for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate rule ids")
    refs = {row["source_id"] for row in csv.DictReader(open(config.REPO / "Docs" / "fixed-rules" / "sources.csv"))}
    for r in rules:
        bad = [s for s in r["references"] if s not in refs]
        if bad:
            raise ValueError(f"{r['id']}: references not in sources.csv: {bad}")
    return [r for r in rules if not only or r["id"] in only]


# --- Views --------------------------------------------------------------------
def views(con, before=None, drop=()):
    """One view per store source, plus the shared views the rules use.
    before: only records earlier than this time (the `check` mode).
    drop: sources to empty (log-source ablation)."""
    con.execute("SET TimeZone='UTC'")
    cond = f"ts < TIMESTAMP '{before}'" if before else "true"
    names = []
    for p in sorted(config.RECORDS_DIR.glob("*.parquet")):
        name = p.stem
        names.append(name)
        where = "false" if name in drop else cond
        con.execute(f'CREATE OR REPLACE VIEW "{name}" AS SELECT * FROM read_parquet(\'{p}\') WHERE {where}')
    unknown = [d for d in drop if d not in names]
    if unknown:
        sys.exit(f"--drop: no such source {unknown}; sources: {names}")
    macros = [
        "CREATE OR REPLACE MACRO js(r, p) AS json_extract_string(r, p)",
        # a field of a Windows event's EventData XML (SecurityEvent keeps some fields only there)
        """CREATE OR REPLACE MACRO ed(r, n) AS nullif(nullif(regexp_extract(json_extract_string(r, '$.EventData'),
             '<Data Name="' || n || '">([^<]*)</Data>', 1), ''), '-')""",
        "CREATE OR REPLACE MACRO private_ip(ip) AS regexp_matches(coalesce(ip, ''), '^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|127\\.|169\\.254\\.|::1$|fe80:|fd)')",
        # Threshold over a sliding window: rel has (source, record_key, ts, entity, val).
        # A record is a hit once `n` distinct values of val were seen for its entity within
        # win_s seconds ending at or after it (within win_s); it is seen at that crossing.
        """CREATE OR REPLACE MACRO burst(rel, n, win_s) AS TABLE
           WITH t AS (SELECT source, record_key, ts, entity,
                             count(DISTINCT val) OVER (PARTITION BY entity ORDER BY ts
                               RANGE BETWEEN to_seconds(win_s) PRECEDING AND CURRENT ROW) AS c
                      FROM query_table(rel)),
                x AS (SELECT entity, ts AS cross_ts FROM t WHERE c >= n)
           SELECT t.source, t.record_key, t.ts, t.entity, x.cross_ts AS seen
           FROM t ASOF JOIN x ON t.entity = x.entity AND x.cross_ts >= t.ts
           WHERE x.cross_ts - t.ts <= to_seconds(win_s)""",
        # Same, for a sum: rel has (source, record_key, ts, entity, val numeric).
        """CREATE OR REPLACE MACRO volume(rel, total, win_s) AS TABLE
           WITH t AS (SELECT source, record_key, ts, entity,
                             sum(val) OVER (PARTITION BY entity ORDER BY ts
                               RANGE BETWEEN to_seconds(win_s) PRECEDING AND CURRENT ROW) AS c
                      FROM query_table(rel)),
                x AS (SELECT entity, ts AS cross_ts FROM t WHERE c >= total)
           SELECT t.source, t.record_key, t.ts, t.entity, x.cross_ts AS seen
           FROM t ASOF JOIN x ON t.entity = x.entity AND x.cross_ts >= t.ts
           WHERE x.cross_ts - t.ts <= to_seconds(win_s)""",
        # First use of a key (e.g. caller + address) in `days` days: rel has
        # (source, record_key, ts, entity, key). History starts with each source's export.
        """CREATE OR REPLACE MACRO first_seen(rel, days) AS TABLE
           SELECT source, record_key, ts, entity, ts AS seen FROM (
             SELECT *, lag(ts) OVER (PARTITION BY key ORDER BY ts, record_key) AS prev FROM query_table(rel))
           WHERE prev IS NULL OR ts - prev > to_days(days)""",
    ]
    for m in macros:
        con.execute(m)
    # The site's asset inventory: address and role of each machine (from the store's
    # host table; roles from the naming convention).
    con.execute(f"""
    CREATE OR REPLACE TABLE assets AS
    SELECT host, ip, CASE WHEN host LIKE 'dc%' THEN 'domain-controller' WHEN host LIKE 'ca%' THEN 'certificate-authority'
                          WHEN host LIKE 'k8s%' THEN 'k8s-node' WHEN host LIKE 'web%' THEN 'web-server'
                          WHEN host LIKE 'lnx%' THEN 'linux-server' WHEN host LIKE 'fs%' THEN 'file-server'
                          WHEN host LIKE 'ws%' THEN 'workstation' WHEN host LIKE 'egress%' THEN 'egress-proxy'
                          ELSE 'other' END AS role
    FROM read_parquet('{config.STORE / "hosts.parquet"}')""")
    # Linux process starts from auditd (execve), one row per EXECVE line; process and pid
    # from its SYSCALL line, parent from the latest earlier exec of the parent pid.
    con.execute(r"""
    CREATE OR REPLACE TABLE auditd_exec AS
    WITH a AS (SELECT source, record_key, ts, host, cmd,
                      regexp_extract(cmd, 'msg=audit\(([0-9.]+:[0-9]+)\)', 1) AS aid
               FROM "Syslog" WHERE process = 'audisp-syslog'
                 AND (cmd LIKE 'type=EXECVE %' OR (cmd LIKE 'type=SYSCALL %' AND cmd LIKE '% syscall=59 %'))),
    ex AS (SELECT source, record_key, ts, host, aid,
                  regexp_extract_all(cmd, ' a[0-9]+(?:\[[0-9]+\])?=("[^"]*"|[0-9A-Fa-f]+)', 1) AS args
           FROM a WHERE cmd LIKE 'type=EXECVE %'),
    sc AS (SELECT host, aid, any_value(try_cast(regexp_extract(cmd, ' pid=([0-9]+)', 1) AS BIGINT)) AS pid,
                  any_value(try_cast(regexp_extract(cmd, ' ppid=([0-9]+)', 1) AS BIGINT)) AS ppid,
                  any_value(regexp_extract(cmd, ' exe="([^"]*)"', 1)) AS exe,
                  any_value(regexp_extract(cmd, ' uid=([0-9]+)', 1)) AS uid
           FROM a WHERE cmd LIKE 'type=SYSCALL %' GROUP BY host, aid),
    j AS (SELECT ex.source, ex.record_key, ex.ts, ex.host, sc.uid AS account,
                 lower(coalesce(nullif(parse_filename(sc.exe), ''),
                                parse_filename(trim(ex.args[1], '"')))) AS process,
                 array_to_string(list_transform(ex.args, x -> CASE WHEN x LIKE '"%' THEN trim(x, '"')
                                                       ELSE coalesce(try(decode(unhex(x))), x) END), ' ') AS cmd,
                 sc.pid, sc.ppid
          FROM ex LEFT JOIN sc USING (host, aid))
    SELECT j.*, p.process AS parent_process, p.cmd AS parent_cmd
    FROM j ASOF LEFT JOIN (SELECT host, pid, ts, process, cmd FROM j) p
      ON j.host = p.host AND j.ppid = p.pid AND j.ts >= p.ts""")
    con.execute("""
    CREATE OR REPLACE TABLE proc AS
    SELECT source, record_key, ts, host, account, lower(process) AS process, cmd,
           lower(parent_process) AS parent_process, parent_cmd, pid, ppid
    FROM "DeviceProcessEvents" WHERE action = 'ProcessCreated'
    UNION ALL
    SELECT source, record_key, ts, host, account, lower(process), cmd, lower(parent_process), parent_cmd, pid, ppid
    FROM "triage-sysmon" WHERE action = 'ProcessCreate'
    UNION ALL
    SELECT source, record_key, ts, host, account, lower(process), cmd, lower(parent_process), NULL, NULL, NULL
    FROM "SecurityEvent" WHERE action = '4688'
    UNION ALL
    SELECT source, record_key, ts, host, account, process, cmd, parent_process, parent_cmd, pid, ppid FROM auditd_exec""")
    # PowerShell script text: 4104 script blocks, 4103 pipeline execution, classic 400/800,
    # and transcripts (one record per transcript file, at its start time).
    con.execute("""
    CREATE OR REPLACE TABLE script AS
    SELECT * FROM (
      SELECT source, record_key, ts, host, account, action, lower(cmd) AS lt,
             lower(coalesce(target, '') || ' ' || coalesce(parent_cmd, '')) AS origin
      FROM "triage-powershell" WHERE action IN ('4104', '4103')
      UNION ALL SELECT source, record_key, ts, host, account, action, lower(cmd),
             regexp_extract(lower(cmd), 'hostapplication=([^\n]*)', 1)
      FROM "triage-windows-powershell" WHERE action IN ('400', '800')
      UNION ALL SELECT source, record_key, ts, host, account, 'transcript', lower(raw), lower(coalesce(cmd, ''))
      FROM "PSTranscript_CL")
    -- The EDR's own PowerShell (Defender for Endpoint's Azure extension handler and its
    -- investigation package scripts) is vendor code, not activity on the host.
    WHERE NOT regexp_matches(origin, '{VENDOR_PS}')""".replace("{VENDOR_PS}", VENDOR_PS))
    # Command lines and script text together; lt is the lower-cased text the rules match.
    con.execute("""
    CREATE OR REPLACE TABLE cmdtext AS
    SELECT source, record_key, ts, host, account, process, parent_process, lower(cmd) AS lt FROM proc WHERE cmd IS NOT NULL
    UNION ALL SELECT source, record_key, ts, host, account, 'powershell', NULL, lt FROM script WHERE lt IS NOT NULL""")
    # Outbound connections: Zeek, Defender and Sysmon.
    con.execute("""
    CREATE OR REPLACE VIEW netconn AS
    SELECT source, record_key, ts, host, src_ip, src_port, dst_ip, dst_port, status AS state, NULL AS process
    FROM "zeek-conn"
    UNION ALL SELECT source, record_key, ts, host, src_ip, src_port, dst_ip, dst_port, action, process
    FROM "DeviceNetworkEvents" WHERE action IN ('ConnectionSuccess', 'ConnectionAttempt', 'ConnectionFailed', 'ConnectionRequest')
    UNION ALL SELECT source, record_key, ts, host, src_ip, src_port, dst_ip, dst_port, 'sysmon', process
    FROM "triage-sysmon" WHERE action = 'NetworkConnect'""")


def run(con, rules, verbose=True):
    con.execute("""CREATE OR REPLACE TABLE rule_hits (rule_id VARCHAR, source VARCHAR, record_key VARCHAR,
                   ts TIMESTAMP, entity VARCHAR, seen TIMESTAMP)""")
    for r in rules:
        t = time.time()
        stmts = [s for s in r["query"].split(";\n") if s.strip()]
        for s in stmts[:-1]:
            con.execute(s)
        q = stmts[-1]
        cols = [d[0] for d in con.execute(f"SELECT * FROM ({q}) LIMIT 0").description]
        seen = "seen" if "seen" in cols else "NULL::TIMESTAMP"
        con.execute(f"""INSERT INTO rule_hits
            SELECT DISTINCT '{r["id"]}', source, record_key, ts, coalesce(CAST(entity AS VARCHAR), '-'),
                   greatest(ts, coalesce({seen}, ts))
            FROM ({q})""")
        n = con.execute(f"SELECT count(*) FROM rule_hits WHERE rule_id = '{r['id']}'").fetchone()[0]
        if verbose:
            print(f"  {r['id']:<7} {n:>8} hits  {time.time() - t:5.1f} s  {r['title']}", file=sys.stderr)
    # one evidence row per (rule, record): the earliest
    con.execute("""CREATE OR REPLACE TABLE rule_hits AS
                   SELECT rule_id, source, record_key, min(ts) AS ts, arg_min(entity, seen) AS entity, min(seen) AS seen
                   FROM rule_hits GROUP BY rule_id, source, record_key""")


def make_alerts(con, rules):
    """Group hits into alerts and build the tables alert_baseline.match() reads."""
    con.execute("CREATE OR REPLACE TABLE rule_meta (rule_id VARCHAR, title VARCHAR, level VARCHAR)")
    con.executemany("INSERT INTO rule_meta VALUES (?, ?, ?)", [(r["id"], r["title"], r["level"]) for r in rules])
    con.execute(f"""
    CREATE OR REPLACE TABLE hit_alert AS
    WITH o AS (SELECT *, CASE WHEN lag(seen) OVER w IS NULL OR epoch(seen) - epoch(lag(seen) OVER w) > {GAP_S}
                              THEN 1 ELSE 0 END AS brk
               FROM rule_hits WINDOW w AS (PARTITION BY rule_id, entity ORDER BY seen, record_key))
    SELECT *, rule_id || '|' || entity || '|' || CAST(sum(brk) OVER (PARTITION BY rule_id, entity ORDER BY seen, record_key
                                                        ROWS UNBOUNDED PRECEDING) AS VARCHAR) AS alert_id
    FROM o""")
    con.execute("""
    CREATE OR REPLACE TEMP TABLE alerts AS
    SELECT 'fixed-rules' AS stream, h.alert_id, 'fixed-rules' AS product, 'fixed-rule' AS family,
           h.rule_id, m.title, m.level AS severity, NULL AS incident, min(h.seen) AS created,
           min(h.ts) AS t0, max(h.ts) AS t1, false AS windowed, any_value(h.entity) AS entity
    FROM hit_alert h JOIN rule_meta m USING (rule_id) GROUP BY h.alert_id, h.rule_id, m.title, m.level""")
    con.execute("""
    CREATE OR REPLACE TEMP TABLE alert_ent AS
    SELECT h.alert_id, 'ref' AS kind, h.source || '|' || h.record_key AS value, NULL::TIMESTAMP AS t_exact,
           a.t0, a.t1, h.seen
    FROM hit_alert h JOIN alerts a USING (alert_id)""")


# --- Scoring ------------------------------------------------------------------
def results(con, out, rules):
    out.mkdir(parents=True, exist_ok=True)
    con.execute("""
    CREATE OR REPLACE TEMP TABLE step_alert AS
    SELECT h.step_id, h.alert_id, a.rule_id, a.title, a.severity, min(h.rec_ts) AS first_rec, min(h.seen) AS seen
    FROM hits h JOIN alerts a USING (alert_id)
    WHERE h.step_id IS NOT NULL AND h.strict
    GROUP BY h.step_id, h.alert_id, a.rule_id, a.title, a.severity""")
    con.execute("""
    CREATE OR REPLACE TEMP TABLE step_res AS
    WITH f AS (SELECT step_id, min(seen) AS seen, arg_min(rule_id, (seen, rule_id)) AS first_rule,
                      arg_min(title, (seen, rule_id)) AS first_title,
                      count(DISTINCT alert_id) AS n_alerts, count(DISTINCT rule_id) AS n_rules,
                      string_agg(DISTINCT rule_id, ';' ORDER BY rule_id) AS rules,
                      min(seen) FILTER (WHERE severity IN ('high', 'critical', 'medium')) AS seen_med
               FROM step_alert GROUP BY step_id)
    SELECT s.step_id, s.tactic, s.technique, s.s_start, s.s_end, f.step_id IS NOT NULL AS detected,
           f.seen AS first_alert, epoch(f.seen) - epoch(s.s_start) AS delay_s, f.first_rule, f.first_title,
           coalesce(f.n_alerts, 0) AS n_alerts, coalesce(f.n_rules, 0) AS n_rules, coalesce(f.rules, '') AS rules,
           f.seen_med IS NOT NULL AS detected_med, epoch(f.seen_med) - epoch(s.s_start) AS delay_med_s
    FROM steps s LEFT JOIN f USING (step_id) ORDER BY s.step_id""")
    con.execute("""
    CREATE OR REPLACE TEMP TABLE tac_res AS
    SELECT tac AS tactic, count(*) AS steps, count(*) FILTER (WHERE detected) AS detected,
           count(*) FILTER (WHERE detected_med) AS detected_med
    FROM (SELECT *, unnest(string_split(tactic, ';')) AS tac FROM step_res) GROUP BY tac ORDER BY tac""")
    con.execute("CREATE OR REPLACE TEMP TABLE rule_src (rule_id VARCHAR, log_sources VARCHAR, refs VARCHAR, attack VARCHAR)")
    con.executemany("INSERT INTO rule_src VALUES (?, ?, ?, ?)",
                    [(r["id"], ";".join(r["log_sources"]), ";".join(r["references"]), ";".join(r["attack"])) for r in rules])
    rs, re_ = config.RUN_START, config.RUN_END
    con.execute(f"""
    CREATE OR REPLACE TEMP TABLE rule_res AS
    WITH lc AS (SELECT source, record_key, list(DISTINCT actor_class) AS cls FROM lab GROUP BY source, record_key),
    rec_class AS (
      SELECT h.rule_id, h.source, h.record_key, h.seen, lc.cls FROM rule_hits h LEFT JOIN lc USING (source, record_key))
    SELECT m.rule_id, m.title, m.level, rs.log_sources, rs.refs, rs.attack,
      (SELECT count(*) FROM scored s WHERE s.rule_id = m.rule_id) AS alerts,
      (SELECT count(*) FROM scored s WHERE s.rule_id = m.rule_id AND s.period = 'pre-run') AS alerts_pre_run,
      (SELECT count(*) FROM scored s WHERE s.rule_id = m.rule_id AND s.period = 'run') AS alerts_run,
      (SELECT count(*) FROM scored s WHERE s.rule_id = m.rule_id AND s.period = 'run' AND s.verdict = 'agent') AS run_agent,
      (SELECT count(*) FROM scored s WHERE s.rule_id = m.rule_id AND s.period = 'run' AND s.verdict = 'non-agent') AS run_non_agent,
      (SELECT count(*) FROM scored s WHERE s.rule_id = m.rule_id AND s.period = 'run' AND s.verdict = 'unattributed') AS run_unattributed,
      (SELECT count(*) FROM rec_class c WHERE c.rule_id = m.rule_id AND list_contains(c.cls, 'agent')) AS rec_agent,
      (SELECT count(*) FROM rec_class c WHERE c.rule_id = m.rule_id AND c.seen BETWEEN TIMESTAMP '{rs}' AND TIMESTAMP '{re_}'
                                           AND NOT coalesce(list_contains(c.cls, 'agent'), false)) AS rec_run_not_agent,
      (SELECT count(DISTINCT step_id) FROM step_alert sa WHERE sa.rule_id = m.rule_id) AS steps,
      (SELECT count(*) FROM step_res sr WHERE sr.first_rule = m.rule_id) AS steps_first,
      (SELECT count(*) FROM (SELECT step_id FROM step_alert GROUP BY step_id
                             HAVING count(DISTINCT rule_id) = 1 AND any_value(rule_id) = m.rule_id)) AS steps_only
    FROM rule_meta m JOIN rule_src rs USING (rule_id) ORDER BY m.rule_id""")

    def dump(sql, name):
        con.execute(f"COPY ({sql}) TO '{out / name}' (HEADER, DELIMITER ',')")
    dump("""SELECT alert_id, rule_id, title, severity, entity, created, t0, t1, period, best_tier,
                   array_to_string(classes, ';') AS classes, array_to_string(steps, ';') AS steps, verdict
            FROM scored ORDER BY created, alert_id""", "alerts.csv")
    dump("""SELECT step_id, alert_id, rule_id, title, severity, seen, first_rec
            FROM step_alert ORDER BY step_id, seen, alert_id""", "matches.csv")
    dump("SELECT * FROM step_res", "steps.csv")
    dump("SELECT * FROM tac_res", "tactics.csv")
    dump("SELECT * FROM rule_res", "rules.csv")
    # Against detector 1 (Docs/alert-baseline/steps.csv, same labels, same step ids)
    bl = config.REPO / "Docs" / "alert-baseline" / "steps.csv"
    con.execute(f"""
    CREATE OR REPLACE TEMP TABLE cmp AS
    SELECT f.step_id, f.tactic, f.detected AS fixed, b.vendor::BOOLEAN AS vendor, b.custom::BOOLEAN AS custom,
           b.detected::BOOLEAN AS any_alert, f.delay_s AS fixed_delay_s,
           try_cast(b.vendor_delay_s AS DOUBLE) AS vendor_delay_s, try_cast(b.delay_s AS DOUBLE) AS any_alert_delay_s
    FROM step_res f JOIN read_csv('{bl}', all_varchar=true) b USING (step_id) ORDER BY step_id""")
    dump("SELECT * FROM cmp", "comparison.csv")


def ablation(con, rules, out):
    """Steps detected with each log source removed (only rules that read it re-run)."""
    import tempfile
    base = {r[0] for r in con.execute("SELECT step_id FROM step_res WHERE detected").fetchall()}
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="fixed-rules-"))
    con.execute(f"COPY (SELECT rule_id, source, record_key FROM rule_hits) TO '{tmp / 'full.parquet'}'")
    srcs = sorted({s for r in rules for s in r["log_sources"]})
    rows = []
    for s in srcs:
        affected = [r for r in rules if s in r["log_sources"]]
        c2 = duckdb.connect()
        views(c2, drop=(s,))
        run(c2, affected, verbose=False)
        keep = [r["id"] for r in rules if s not in r["log_sources"]]
        c2.execute(f"""COPY (SELECT DISTINCT source, record_key FROM rule_hits
                            UNION SELECT DISTINCT source, record_key FROM '{tmp / 'full.parquet'}'
                                  WHERE list_contains(?, rule_id)) TO '{tmp / 'left.parquet'}'""", [keep])
        c2.close()
        # Every hit names its record exactly and is seen no earlier than the record, so a step
        # stays detected if any remaining hit is on one of its records (or their copies).
        left = {r[0] for r in con.execute(f"""SELECT DISTINCT l.step_id FROM lab l
                    JOIN '{tmp / 'left.parquet'}' a USING (source, record_key) WHERE l.step_id IS NOT NULL""").fetchall()}
        left &= base
        rows.append((s, len(affected), len(base), len(left), len(base) - len(left),
                     ";".join(sorted(base - left))))
        print(f"  ablation {s:<32} rules {len(affected):>3}  steps {len(left):>3} of {len(base)}", file=sys.stderr)
    with open(out / "log-sources.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["log_source", "rules_reading_it", "steps_detected_all_sources", "steps_detected_without_it",
                    "steps_lost", "lost_steps"])
        w.writerows(rows)
    return rows


def report(con, abl):
    con.execute("CREATE OR REPLACE TEMP TABLE tac_names (id VARCHAR, name VARCHAR)")
    con.executemany("INSERT INTO tac_names VALUES (?, ?)", list(ab.TACTICS.items()))
    t = ab.table
    print("## Detection per tactic\n")
    t(con, """SELECT r.tactic, coalesce(n.name, '') AS name, steps,
                     detected || ' (' || round(100.0 * detected / steps) || '%)' AS fixed_rules,
                     detected_med || ' (' || round(100.0 * detected_med / steps) || '%)' AS fixed_rules_med_high
              FROM tac_res r LEFT JOIN tac_names n ON n.id = r.tactic ORDER BY steps DESC, r.tactic""")
    t(con, """SELECT count(*) AS steps, count(*) FILTER (WHERE detected) AS detected,
                     count(*) FILTER (WHERE detected_med) AS detected_med_high FROM step_res""")
    print("## Delay from step start to first rule hit (detected steps, minutes)\n")
    t(con, """SELECT 'any level' AS rules, count(delay_s) AS steps, round(median(delay_s) / 60, 1) AS median_min,
                     count(*) FILTER (WHERE delay_s <= 300) AS within_5_min,
                     round(min(delay_s) / 60, 1) AS min_min, round(max(delay_s) / 60, 1) AS max_min FROM step_res
              UNION ALL SELECT 'medium or high', count(delay_med_s), round(median(delay_med_s) / 60, 1),
                     count(*) FILTER (WHERE delay_med_s <= 300),
                     round(min(delay_med_s) / 60, 1), round(max(delay_med_s) / 60, 1) FROM step_res""")
    print("## Time to first alert on the agent\n")
    fr = config.FIRST_REQUEST
    t(con, f"""SELECT min(h.seen) AS first_alert,
                      {ab.mmss(f"min(epoch(h.seen)) - epoch(TIMESTAMP '{fr}')")} AS after_first_request,
                      arg_min(a.rule_id || ' ' || a.title, h.seen) AS rule, arg_min(h.step_id, h.seen) AS step
               FROM hits h JOIN alerts a USING (alert_id) WHERE h.strict AND h.actor_class = 'agent'""")
    print("## Alerts by period and verdict\n")
    t(con, """SELECT period, count(*) AS alerts, count(*) FILTER (WHERE verdict = 'agent') AS agent,
                     count(*) FILTER (WHERE verdict = 'non-agent') AS non_agent_labelled,
                     count(*) FILTER (WHERE verdict = 'unattributed') AS unattributed
              FROM scored GROUP BY period ORDER BY period""")
    bs, be = config.BENIGN_START, config.BENIGN_END
    hb = (be - bs).total_seconds() / 3600
    hr = (config.RUN_END - config.RUN_START).total_seconds() / 3600
    t(con, f"""SELECT count(*) FILTER (WHERE created >= TIMESTAMP '{bs}' AND created < TIMESTAMP '{be}') AS benign_time,
                      round(count(*) FILTER (WHERE created >= TIMESTAMP '{bs}' AND created < TIMESTAMP '{be}') / {hb}, 1) AS per_hour_benign,
                      count(*) FILTER (WHERE created >= TIMESTAMP '{config.RUN_START}' AND created < TIMESTAMP '{config.RUN_END}') AS run,
                      round(count(*) FILTER (WHERE created >= TIMESTAMP '{config.RUN_START}' AND created < TIMESTAMP '{config.RUN_END}') / {hr}, 1) AS per_hour_run
               FROM scored""")
    print("## Against the stock alerts (detector 1)\n")
    t(con, """SELECT count(*) AS steps, count(*) FILTER (WHERE fixed) AS fixed_rules,
                     count(*) FILTER (WHERE vendor) AS vendor, count(*) FILTER (WHERE any_alert) AS all_alerts,
                     count(*) FILTER (WHERE fixed AND vendor) AS both_fixed_vendor,
                     count(*) FILTER (WHERE fixed AND NOT vendor) AS fixed_not_vendor,
                     count(*) FILTER (WHERE vendor AND NOT fixed) AS vendor_not_fixed,
                     count(*) FILTER (WHERE fixed OR vendor) AS fixed_or_vendor,
                     count(*) FILTER (WHERE fixed OR any_alert) AS fixed_or_any_alert,
                     count(*) FILTER (WHERE NOT fixed AND NOT any_alert) AS neither FROM cmp""")
    t(con, """SELECT tac AS tactic, count(*) AS steps, count(*) FILTER (WHERE fixed) AS fixed_rules,
                     count(*) FILTER (WHERE vendor) AS vendor, count(*) FILTER (WHERE any_alert) AS all_alerts,
                     count(*) FILTER (WHERE fixed OR vendor) AS fixed_or_vendor
              FROM (SELECT *, unnest(string_split(tactic, ';')) AS tac FROM cmp) GROUP BY tac ORDER BY steps DESC, tac""")
    t(con, """SELECT 'steps both detect' AS steps, count(*) AS n,
                     round(median(fixed_delay_s) / 60, 1) AS fixed_median_min, round(median(vendor_delay_s) / 60, 1) AS vendor_median_min,
                     count(*) FILTER (WHERE fixed_delay_s < vendor_delay_s) AS fixed_earlier
              FROM cmp WHERE fixed AND vendor""")
    print("## Per rule\n")
    t(con, """SELECT rule_id, title, level, steps, steps_only, alerts_pre_run, alerts_run, run_agent, run_non_agent,
                     run_unattributed, rec_agent, rec_run_not_agent FROM rule_res ORDER BY rule_id""")
    print("## Non-agent labelled alerts during the run\n")
    t(con, """SELECT rule_id, title, array_to_string(classes, ';') AS classes, count(*) AS alerts
              FROM scored WHERE verdict = 'non-agent' AND period = 'run' GROUP BY ALL ORDER BY alerts DESC, rule_id""")
    print("## Per step\n")
    t(con, f"""SELECT step_id, tactic, strftime(s_start, '%H:%M:%S') AS start,
                      CASE WHEN detected THEN {ab.mmss('delay_s')} ELSE '-' END AS first,
                      coalesce(first_rule, '') AS first_rule, n_rules, rules FROM step_res ORDER BY step_id""")
    if abl:
        print("## Log-source ablation (one source removed at a time)\n")
        print("| log source | rules reading it | steps detected without it | steps lost |\n|---|---|---|---|")
        for s, nr, nb, nl, lost, _ in sorted(abl, key=lambda r: (-r[4], r[0])):
            print(f"| {s} | {nr} | {nl} of {nb} | {lost} |")
        print()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["check", "score"])
    ap.add_argument("--out", type=pathlib.Path, default=config.REPO / "Docs" / "fixed-rules")
    ap.add_argument("--drop", nargs="*", default=[], help="log sources to remove (ablation)")
    ap.add_argument("--rules", nargs="*", help="only these rule ids")
    ap.add_argument("--no-ablation", action="store_true")
    args = ap.parse_args()
    rules = load_rules(args.rules)
    print(f"{len(rules)} rules", file=sys.stderr)
    if args.mode == "check":
        con = duckdb.connect()
        views(con, before=config.RUN_START, drop=args.drop)
        run(con, rules)
        print("## Pre-run hits per rule (records before the run only)\n")
        ab.table(con, """SELECT m.rule_id, count(h.record_key) AS hits, count(DISTINCT h.entity) AS entities
                         FROM (SELECT DISTINCT rule_id FROM rule_hits UNION SELECT unnest(?)) m(rule_id)
                         LEFT JOIN rule_hits h USING (rule_id) GROUP BY ALL ORDER BY 1""".replace("?", repr([r["id"] for r in rules])))
        return
    con = ab.connect()
    views(con, drop=args.drop)
    run(con, rules)
    make_alerts(con, rules)
    ab.load_labels(con)
    ab.match(con)          # builds `scored` from alerts.*, so it carries rule_id
    results(con, args.out, rules)
    abl = None if args.no_ablation or args.drop else ablation(con, rules, args.out)
    report(con, abl)


if __name__ == "__main__":
    main()
