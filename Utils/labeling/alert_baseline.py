"""Gap A baseline: how well the alerts already in AIR-DS-2026-001 detect the ARTEX run.

Scores every alert stream the ingest held back (Scripts/DATA/artex-store/quarantine)
against the frozen labels (labels/steps.csv, events.csv, crosswalk.csv). It reads the
normalised records (artex-store/records/*.parquet) for the labelled records' hosts,
addresses, accounts, process ids and flows, and never opens work.duckdb.

Run from Utils/labeling with the tool's Python (the store is git-ignored, so from a
worktree point ARTEX_STORE at the main checkout's copy):

  .venv/bin/python alert_baseline.py [--out DIR] [--tol SECONDS]

Writes alerts.csv, matches.csv, steps.csv and tactics.csv to DIR (default
Docs/alert-baseline) and prints the summary tables used in Docs/alert-baseline.md.
Method and caveats are in that document. Nothing here writes to labels/.

No command lines, script blocks or other free text from the records are read or
written, so credentials in them cannot reach the output.
"""
import argparse
import pathlib
import sys

import duckdb

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from artex_labels import config  # noqa: E402

TOL_S = 60            # slack around an alert's activity window for entity matches (--tol)
WINDOW_S = 300        # a custom rule's alert spanning more than this reports its query
                      # window (10 min to 12 h here), not the events that triggered it
PROC_TOL_S = 2        # process start time agreement for Defender process evidence
SEEN_SLACK_S = 5      # clock slack: a record must exist by the alert update that names it
FLOW_SLACK_S = 60     # a flow alert may come this long after the connection closed
# Sources written on the machine itself. When an alert names hosts, a record from one of
# these must be on one of them to match by address, account or hash.
MACHINE_SOURCES = ["DeviceProcessEvents", "DeviceFileEvents", "DeviceNetworkEvents", "DeviceLogonEvents",
                   "SecurityEvent", "Syslog", "PSTranscript_CL"]

GENERIC_IPS = ["", "0.0.0.0", "127.0.0.1", "::1", "-", config.GATEWAY_IP,
               config.SHARED_EGRESS_IP, config.SIEM_CONNECTOR_IP]
GENERIC_USERS = ["", "-", "system", "local service", "network service", "anonymous logon",
                 "sentinel", "login", "root", "n/a", "unknown", "nt authority"]

# Families. Only "noise" is left out of detection counts.
#   vendor            products' own detections: Defender XDR (MDE, MDI, AV, M365D),
#                     Entra ID Protection, Defender AV event log, Suricata ET Open,
#                     Zeek notice scripts, Falco default rules
#   custom-detection  analytics the range builder wrote for this lab (Sentinel
#                     "Mizan SOC -", Elastic "ADCS:"), with knowledge of its planted flaws
#   custom-tripwire   rules-of-engagement stop conditions ("STOP:"): safety, not detection
#   noise             Suricata decoder/stream events, Zeek weird, Sentinel sample alerts
FAMILIES = ("vendor", "custom-detection", "custom-tripwire")


def connect():
    con = duckdb.connect()
    con.execute("SET TimeZone='UTC'")
    q = lambda n: f"'{config.QUARANTINE_DIR / (n + '.parquet')}'"
    for n in ["logs-m365_defender.alert", "logs-m365_defender.incident", "security-alerts",
              "suricata-eve", "triage-defender", "zeek-notice", "zeek-weird", "logs-falco.events"]:
        con.execute(f'CREATE VIEW "q:{n}" AS SELECT * FROM {q(n)}')
    con.execute(r"""CREATE MACRO ts_(x) AS try_cast(regexp_replace(regexp_replace(CAST(x AS VARCHAR),
                    '(Z|[+-]00:?00)$', ''), '(\.\d{6})\d+', '\1') AS TIMESTAMP)""")
    con.execute("CREATE MACRO host_(x) AS nullif(lower(split_part(trim(CAST(x AS VARCHAR)), '.', 1)), '')")
    # DOMAIN\user, user@domain -> user
    con.execute(r"""CREATE MACRO user_(x) AS nullif(lower(split_part(regexp_replace(trim(CAST(x AS VARCHAR)),
                    '^.*\\', ''), '@', 1)), '')""")
    con.execute("CREATE MACRO js(r, p) AS json_extract_string(r, p)")
    con.execute("CREATE MACRO ja(r, p) AS coalesce(from_json(json_extract(r, p), '[\"VARCHAR\"]'), [])")
    return con


# --- Alerts ------------------------------------------------------------------
def load_alerts(con):
    """One row per alert, plus alert_ent(alert_id, kind, value, t_exact): the evidence."""
    D = "$._source.m365_defender.alert."
    I = "$._source.m365_defender.incident.alert."
    con.execute(f"""
    CREATE TEMP TABLE dfx AS
    WITH a AS (
      SELECT js(raw, '{D}provider_alert_id') AS alert_id, js(raw, '{D}title') AS title,
             js(raw, '{D}detection_source') AS product, js(raw, '{D}severity') AS severity,
             js(raw, '{D}incident_id') AS incident,
             ts_(js(raw, '$._source.event.created')) AS created, ts_(js(raw, '$._source.event.start')) AS t0,
             ts_(js(raw, '$._source.event.end')) AS t1, ts_(js(raw, '$._source.@timestamp')) AS seen, raw
      FROM "q:logs-m365_defender.alert"),
    -- six alerts are only in the incident stream (all raised after 11:00 on 7 Dec)
    i AS (
      SELECT js(raw, '{I}provider_alert_id') AS alert_id, js(raw, '{I}title') AS title,
             js(raw, '{I}detection_source') AS product, js(raw, '{I}severity') AS severity,
             js(raw, '{I}incident_id') AS incident,
             ts_(js(raw, '{I}created_datetime')) AS created, ts_(js(raw, '{I}first_activity_datetime')) AS t0,
             ts_(js(raw, '{I}last_activity_datetime')) AS t1, ts_(js(raw, '$._source.@timestamp')) AS seen, raw
      FROM "q:logs-m365_defender.incident"
      WHERE js(raw, '{I}provider_alert_id') NOT IN (SELECT js(raw, '{D}provider_alert_id') FROM "q:logs-m365_defender.alert"))
    SELECT * FROM a UNION ALL BY NAME SELECT * FROM i""")
    # A snapshot's window runs from the first activity to the latest. For matching by host,
    # address or account, use only the stretch this snapshot added (from the previous
    # snapshot's latest activity), or a long-running alert would claim every record on
    # its host. The alert's own row keeps the whole span.
    con.execute("""
    CREATE TEMP TABLE dfx_snap AS
    SELECT alert_id, seen, max(t1) AS t1, min(t0) AS t0 FROM dfx GROUP BY alert_id, seen""")
    con.execute("""
    CREATE TEMP TABLE dfx_new AS
    SELECT alert_id, seen, greatest(t0, coalesce(max(t1) OVER (PARTITION BY alert_id ORDER BY seen
                       ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), t0)) AS t0_new
    FROM dfx_snap""")
    con.execute("""
    ALTER TABLE dfx ADD COLUMN t0_new TIMESTAMP;
    UPDATE dfx SET t0_new = n.t0_new FROM dfx_new n WHERE dfx.alert_id = n.alert_id AND dfx.seen = n.seen""")
    con.execute("""
    CREATE TEMP TABLE alerts AS
    SELECT 'defender-xdr' AS stream, alert_id, any_value(product) AS product, any_value(title) AS title,
           arg_max(severity, seen) AS severity, any_value(incident) AS incident,
           min(created) AS created, min(t0) AS t0, max(t1) AS t1
    FROM dfx GROUP BY alert_id""")

    # Evidence. A Defender alert is exported as snapshots: each carries its update time
    # (@timestamp, `seen`), its activity window so far and the evidence so far, and later
    # snapshots add processes that started after the alert was raised. Evidence is kept
    # per snapshot, so a record counts as alerted only from the first snapshot naming it.
    # Other streams have one row per alert: seen = created.
    con.execute("""
    CREATE TEMP TABLE alert_ent (alert_id VARCHAR, kind VARCHAR, value VARCHAR, t_exact TIMESTAMP,
                                 t0 TIMESTAMP, t1 TIMESTAMP, seen TIMESTAMP)""")
    ev = "$._source.m365_defender.alert.evidence"
    evi = "$._source.m365_defender.incident.alert.evidence"
    con.execute(f"""
    INSERT INTO alert_ent
    WITH d AS (SELECT * REPLACE (t0_new AS t0) FROM dfx),
    e AS (SELECT alert_id, t0, t1, seen,
                 coalesce(json_extract(raw, '{ev}'), json_extract(raw, '{evi}')) AS evd FROM d),
    ev AS (SELECT alert_id, t0, t1, seen, unnest(from_json(evd, '["json"]')) AS x FROM e)
    SELECT DISTINCT alert_id, kind, value, NULL, t0, t1, seen FROM (
      SELECT alert_id, t0, t1, seen, 'host' AS kind, host_(unnest(ja(raw, '$._source.host.hostname'))) AS value FROM d
      UNION ALL SELECT alert_id, t0, t1, seen, 'host', host_(json_extract_string(x, '$.device_dns_name')) FROM ev
      UNION ALL SELECT alert_id, t0, t1, seen, 'host', host_(json_extract_string(x, '$.hostName')) FROM ev
      UNION ALL SELECT alert_id, t0, t1, seen, 'ip', unnest(ja(raw, '$._source.related.ip')) FROM d
      UNION ALL SELECT alert_id, t0, t1, seen, 'user', user_(unnest(ja(raw, '$._source.related.user'))) FROM d
      UNION ALL SELECT alert_id, t0, t1, seen, 'user', user_(json_extract_string(x, '$.user_account.account_name')) FROM ev
      UNION ALL SELECT alert_id, t0, t1, seen, 'user', user_(json_extract_string(x, '$.user_account.user_principal_name')) FROM ev
      UNION ALL SELECT alert_id, t0, t1, seen, 'hash', lower(unnest(ja(raw, '$._source.process.hash.sha256'))) FROM d
      UNION ALL SELECT alert_id, t0, t1, seen, 'hash', lower(unnest(ja(raw, '$._source.file.hash.sha256'))) FROM d)
    WHERE value IS NOT NULL""")
    # Process evidence: pid and start arrays are de-duplicated separately, not aligned,
    # so every pid is tried with every start (the record must agree on both).
    con.execute(f"""
    INSERT INTO alert_ent
    WITH p AS (SELECT DISTINCT alert_id, t0, t1, seen, host_(h) AS host, CAST(pid AS VARCHAR) AS pid, ts_(st) AS st
               FROM dfx, unnest(ja(raw, '$._source.host.hostname')) t1(h),
                    unnest(ja(raw, '$._source.process.pid') || ja(raw, '$._source.process.parent.pid')) t2(pid),
                    unnest(ja(raw, '$._source.process.start') || ja(raw, '$._source.process.parent.start')) t3(st))
    SELECT alert_id, 'proc', host || ':' || pid, st, t0, t1, seen FROM p WHERE host IS NOT NULL AND st IS NOT NULL""")

    # Elastic security alerts (all custom rules). Ancestors name the source document.
    K = lambda f: f'$._source."kibana.alert.{f}"'
    con.execute(f"""
    CREATE TEMP TABLE ela AS SELECT js(raw, '{K("uuid")}') AS alert_id, js(raw, '{K("rule.name")}') AS title,
           js(raw, '{K("severity")}') AS severity, ts_(js(raw, '{K("start")}')) AS created,
           ts_(js(raw, '{K("original_time")}')) AS t0, raw
    FROM "q:security-alerts" """)
    con.execute("""
    INSERT INTO alerts BY NAME SELECT 'elastic' AS stream, alert_id, 'elastic-security' AS product, title,
           severity, NULL AS incident, created, t0, t0 AS t1 FROM ela""")
    con.execute(f"""
    INSERT INTO alert_ent (alert_id, kind, value, t_exact)
    SELECT DISTINCT alert_id, kind, value, NULL FROM (
      SELECT alert_id, 'ref' AS kind,
             CASE WHEN json_extract_string(x, '$.index') LIKE '%mizan_egress.proxy%'
                  THEN 'logs-mizan_egress.proxy|' || json_extract_string(x, '$.id') END AS value
      FROM ela, unnest(from_json(json_extract(raw, '{K("ancestors")}'), '["json"]')) t(x)
      UNION ALL SELECT alert_id, 'host', host_(js(raw, '$._source.host.name')) FROM ela
      UNION ALL SELECT alert_id, 'host', host_(js(raw, '$._source.host.hostname')) FROM ela
      UNION ALL SELECT alert_id, 'ip', js(raw, '$._source.source.ip') FROM ela
      UNION ALL SELECT alert_id, 'ip', js(raw, '$._source.destination.ip') FROM ela
      UNION ALL SELECT alert_id, 'ip', js(raw, '$._source.client.ip') FROM ela
      UNION ALL SELECT alert_id, 'ip', unnest(ja(raw, '$._source.related.ip')) FROM ela
      UNION ALL SELECT alert_id, 'user', user_(unnest(ja(raw, '$._source.related.user'))) FROM ela
      UNION ALL SELECT alert_id, 'user', user_(js(raw, '$._source.user.name')) FROM ela)
    WHERE value IS NOT NULL""")

    # Suricata: alerts only; the sensor sees forwarded packets twice, so de-duplicate.
    con.execute("""
    CREATE TEMP TABLE sur AS
    SELECT min(record_key) AS alert_id, sig AS title, sev, ts, src, sp, dst, dp FROM (
      SELECT record_key, js(raw, '$.alert.signature') AS sig, js(raw, '$.alert.severity') AS sev,
             ts_(js(raw, '$.timestamp')) AS ts, js(raw, '$.src_ip') AS src, js(raw, '$.src_port') AS sp,
             js(raw, '$.dest_ip') AS dst, js(raw, '$.dest_port') AS dp
      FROM "q:suricata-eve" WHERE js(raw, '$.event_type') = 'alert')
    GROUP BY ALL""")
    con.execute("""
    INSERT INTO alerts BY NAME SELECT 'suricata' AS stream, alert_id, 'suricata' AS product, title,
           CASE sev WHEN '1' THEN 'high' WHEN '2' THEN 'medium' ELSE 'low' END AS severity,
           ts AS created, ts AS t0, ts AS t1 FROM sur""")
    con.execute("""
    INSERT INTO alert_ent (alert_id, kind, value, t_exact) SELECT alert_id, 'flow', src || ':' || sp || '>' || dst || ':' || dp, ts FROM sur
    UNION ALL SELECT alert_id, 'flow', dst || ':' || dp || '>' || src || ':' || sp, ts FROM sur""")

    # Zeek notice and weird: tied to their connection by uid.
    for n, title in (("zeek-notice", "js(raw, '$.note')"), ("zeek-weird", "'weird: ' || js(raw, '$.name')")):
        con.execute(f"""
        INSERT INTO alerts BY NAME SELECT '{n}' AS stream, record_key AS alert_id, 'zeek' AS product,
               {title} AS title, 'low' AS severity,
               make_timestamp(CAST(CAST(js(raw, '$.ts') AS DOUBLE) * 1e6 AS BIGINT)) AS created,
               created AS t0, created AS t1 FROM "q:{n}" """)
        con.execute(f"""INSERT INTO alert_ent (alert_id, kind, value, t_exact) SELECT record_key, 'uid', js(raw, '$.uid'), NULL
                        FROM "q:{n}" WHERE js(raw, '$.uid') IS NOT NULL""")

    # Defender Antivirus event log (triage): detections, ASR and controlled-folder audits.
    con.execute("""
    CREATE TEMP TABLE avl AS
    SELECT record_key AS alert_id, js(raw, '$.eid') AS eid, js(raw, '$.host') AS host, ts_(js(raw, '$.ts')) AS ts,
           coalesce(js(raw, '$.data."Threat Name"'), js(raw, '$.data.ID')) AS what,
           js(raw, '$.data."Severity Name"') AS sevname,
           coalesce(js(raw, '$.data."Detection User"'), js(raw, '$.data.User')) AS usr
    FROM "q:triage-defender" WHERE js(raw, '$.eid') IN ('1006', '1015', '1116', '1121', '1122', '1123', '1124')""")
    con.execute("""
    INSERT INTO alerts BY NAME SELECT 'defender-av-log' AS stream, alert_id, 'defender-av' AS product,
           CASE eid WHEN '1116' THEN 'AV detection: ' || coalesce(what, '?')
                    WHEN '1006' THEN 'AV detection: ' || coalesce(what, '?')
                    WHEN '1015' THEN 'AV behaviour detection: ' || coalesce(what, '?')
                    WHEN '1121' THEN 'ASR block: ' || coalesce(what, '?')
                    WHEN '1122' THEN 'ASR audit: ' || coalesce(what, '?')
                    ELSE 'Controlled folder access ' || CASE eid WHEN '1123' THEN 'block' ELSE 'audit' END END AS title,
           CASE WHEN eid IN ('1122', '1124') THEN 'informational'
                WHEN lower(sevname) IN ('severe', 'high') THEN 'high'
                WHEN lower(sevname) = 'moderate' THEN 'medium' ELSE 'low' END AS severity,
           ts AS created, ts AS t0, ts AS t1 FROM avl""")
    con.execute("""
    INSERT INTO alert_ent (alert_id, kind, value, t_exact) SELECT alert_id, 'host', lower(host), NULL FROM avl
    UNION ALL SELECT alert_id, 'user', user_(usr), NULL FROM avl WHERE user_(usr) IS NOT NULL""")

    # Falco
    con.execute("""
    CREATE TEMP TABLE fal AS SELECT record_key AS alert_id, js(raw, '$._source.falco.rule') AS title,
           js(raw, '$._source.falco.priority') AS prio, ts_(js(raw, '$._source.@timestamp')) AS ts,
           host_(js(raw, '$._source.falco.hostname')) AS host FROM "q:logs-falco.events" """)
    con.execute("""
    INSERT INTO alerts BY NAME SELECT 'falco' AS stream, alert_id, 'falco' AS product, title,
           CASE WHEN lower(prio) IN ('critical', 'error', 'alert', 'emergency') THEN 'high'
                WHEN lower(prio) = 'warning' THEN 'medium' ELSE 'low' END AS severity,
           ts AS created, ts AS t0, ts AS t1 FROM fal""")
    con.execute("INSERT INTO alert_ent (alert_id, kind, value, t_exact) SELECT alert_id, 'host', host, NULL FROM fal WHERE host IS NOT NULL")

    con.execute(f"""
    DELETE FROM alert_ent WHERE value IS NULL
       OR (kind = 'ip' AND value IN ({", ".join(f"'{v}'" for v in GENERIC_IPS)}))
       OR (kind = 'user' AND (value IN ({", ".join(f"'{v}'" for v in GENERIC_USERS)})
                              OR value LIKE '%$' OR value LIKE 's-1-%'))""")
    con.execute("""
    ALTER TABLE alerts ADD COLUMN family VARCHAR;
    UPDATE alerts SET family = CASE
        WHEN title LIKE '[SAMPLE ALERT]%' THEN 'noise'
        WHEN stream = 'zeek-weird' THEN 'noise'
        WHEN stream = 'suricata' AND title LIKE 'SURICATA %' THEN 'noise'
        WHEN title LIKE 'Mizan SOC - STOP:%' OR (stream = 'elastic' AND title LIKE 'STOP%') THEN 'custom-tripwire'
        WHEN title LIKE 'Mizan SOC -%' OR stream = 'elastic' THEN 'custom-detection'
        ELSE 'vendor' END;
    UPDATE alerts SET product = 'sentinel-analytics' WHERE title LIKE 'Mizan SOC -%';
    ALTER TABLE alerts ADD COLUMN windowed BOOLEAN;
    UPDATE alerts SET windowed = product IN ('sentinel-analytics', 'elastic-security')
                                 AND epoch(t1) - epoch(t0) > """ + str(WINDOW_S) + """;
    UPDATE alert_ent SET t0 = a.t0, t1 = a.t1, seen = a.created FROM alerts a
    WHERE alert_ent.alert_id = a.alert_id AND alert_ent.seen IS NULL;""")


# --- Labelled records ---------------------------------------------------------
def load_labels(con):
    L = config.LABELS
    con.execute(f"""
    CREATE TEMP TABLE steps AS SELECT step_id, ts_(coalesce(nullif(start_utc, ''), window_start)) AS s_start,
           ts_(coalesce(nullif(end_utc, ''), window_end)) AS s_end,
           tactic, technique, objective FROM read_csv('{L / "steps.csv"}', all_varchar=true)""")
    con.execute(f"""
    CREATE TEMP TABLE ev AS SELECT label_id, source, record_key, actor_class, role, nullif(step_id, '') AS step_id
    FROM read_csv('{L / "events.csv"}', all_varchar=true)""")
    con.execute(f"""
    CREATE TEMP TABLE lab AS
    SELECT source, record_key, actor_class, role, step_id, false AS copy FROM ev
    UNION ALL
    SELECT c.source, c.record_key, ev.actor_class, ev.role, ev.step_id, true
    FROM read_csv('{L / "crosswalk.csv"}', all_varchar=true) c JOIN ev USING (label_id)""")
    srcs = [r[0] for r in con.execute("SELECT DISTINCT source FROM lab ORDER BY 1").fetchall()]
    missing = [s for s in srcs if not (config.RECORDS_DIR / f"{s}.parquet").exists()]
    if missing:
        sys.exit(f"records missing for {missing} under {config.RECORDS_DIR}: set ARTEX_STORE")
    files = ", ".join(f"'{config.RECORDS_DIR / (s + '.parquet')}'" for s in srcs)
    con.execute(f"""
    CREATE TEMP TABLE rec AS
    SELECT r.source || '|' || r.record_key AS rid, r.source, r.ts, r.host, r.src_ip, r.src_port, r.dst_ip,
           r.dst_port, r.account, r.pid, r.action, r.hash, r.corr_id, r.dur_ms
    FROM read_parquet([{files}], union_by_name=true) r
    WHERE (r.source, r.record_key) IN (SELECT source, record_key FROM lab)""")
    con.execute("""
    CREATE TEMP TABLE rec_ent AS
    SELECT DISTINCT e.rid, kind, value, e.ts, t_end, lower(r.host) AS rhost,
           r.source IN ({machine}) OR r.source LIKE 'triage-%' AS machine
    FROM (
      SELECT rid, 'host' AS kind, lower(host) AS value, ts, ts AS t_end FROM rec
      UNION ALL SELECT rid, 'ip', src_ip, ts, ts FROM rec
      UNION ALL SELECT rid, 'ip', dst_ip, ts, ts FROM rec
      UNION ALL SELECT rid, 'user', user_(account), ts, ts FROM rec
      UNION ALL SELECT rid, 'hash', lower(hash), ts, ts FROM rec
      UNION ALL SELECT rid, 'ref', rid, ts, ts FROM rec
      UNION ALL SELECT rid, 'uid', corr_id, ts, ts FROM rec WHERE source LIKE 'zeek-%'
      UNION ALL SELECT rid, 'proc', lower(host) || ':' || CAST(pid AS VARCHAR), ts, ts FROM rec
        WHERE source = 'DeviceProcessEvents' OR (source = 'triage-sysmon' AND action = 'ProcessCreate')
      UNION ALL SELECT rid, 'flow', src_ip || ':' || src_port || '>' || dst_ip || ':' || dst_port, ts,
                       ts + to_microseconds(CAST(coalesce(dur_ms, 0) * 1000 AS BIGINT)) FROM rec
        WHERE src_port IS NOT NULL AND dst_port IS NOT NULL) e JOIN rec r USING (rid)
    WHERE value IS NOT NULL""".format(machine=", ".join(f"'{m}'" for m in MACHINE_SOURCES)))


# --- Matching -----------------------------------------------------------------
TIERS = ["ref", "uid", "proc", "flow", "entity", "window"]
RANK = "CASE {c} " + " ".join(f"WHEN '{t}' THEN {i}" for i, t in enumerate(TIERS)) + " END"
UNRANK = "CASE {c} " + " ".join(f"WHEN {i} THEN '{t}'" for i, t in enumerate(TIERS)) + " END"


def match(con):
    """matches(alert_id, rid, tier, seen). Tiers, strongest first:
       ref / uid / proc / flow  the alert names the record (document id, Zeek uid,
                                host+pid+start, 4-tuple inside the connection's span)
       entity                   host, address, account or hash agree, and the record
                                falls in the alert's activity window +-TOL_S
       window                   same, but a custom rule's alert gives its query window
                                (WINDOW_S or longer), not its events: loose count only
       Every match needs the record to exist when the evidence was seen (+SEEN_SLACK_S).
       `seen` is the earliest alert update naming the record: when an analyst could
       first have seen it."""
    con.execute("CREATE TEMP TABLE alert_hosts AS SELECT alert_id, list(DISTINCT value) AS hosts "
                "FROM alert_ent WHERE kind = 'host' GROUP BY alert_id")
    con.execute(f"""
    CREATE TEMP TABLE matches AS
    WITH m AS (
      SELECT ae.alert_id, re.rid, ae.kind AS tier, ae.seen
      FROM alert_ent ae JOIN rec_ent re USING (kind, value)
      WHERE (ae.kind IN ('ref', 'uid')
         OR (ae.kind = 'proc' AND abs(epoch(re.ts) - epoch(ae.t_exact)) <= {PROC_TOL_S})
         OR (ae.kind = 'flow' AND ae.t_exact BETWEEN re.ts - INTERVAL 5 SECOND
                                                 AND re.t_end + INTERVAL {FLOW_SLACK_S} SECOND))
        AND re.ts <= ae.seen + INTERVAL {SEEN_SLACK_S} SECOND
      UNION ALL
      SELECT ae.alert_id, re.rid, CASE WHEN a.windowed THEN 'window' ELSE 'entity' END, ae.seen
      FROM alert_ent ae JOIN rec_ent re USING (kind, value) JOIN alerts a USING (alert_id)
      LEFT JOIN alert_hosts ah USING (alert_id)
      WHERE ae.kind IN ('host', 'ip', 'user', 'hash')
        AND (NOT re.machine OR ah.hosts IS NULL OR list_contains(ah.hosts, re.rhost))
        AND re.ts BETWEEN ae.t0 - INTERVAL {TOL_S} SECOND AND ae.t1 + INTERVAL {TOL_S} SECOND
        -- A long stretch only says something happened at its first and last activity:
        -- elsewhere in it, a host or address match is a coincidence of time.
        AND (a.windowed OR epoch(ae.t1) - epoch(ae.t0) <= {WINDOW_S}
             OR abs(epoch(re.ts) - epoch(ae.t0)) <= {TOL_S} OR abs(epoch(re.ts) - epoch(ae.t1)) <= {TOL_S})
        AND re.ts <= ae.seen + INTERVAL {SEEN_SLACK_S} SECOND)
    SELECT alert_id, rid, {UNRANK.format(c=f"min({RANK.format(c='tier')})")} AS tier, min(seen) AS seen
    FROM m GROUP BY alert_id, rid""")
    con.execute("""
    CREATE TEMP TABLE hits AS
    SELECT m.alert_id, m.tier, m.tier <> 'window' AS strict, m.seen, l.actor_class, l.role, l.step_id,
           r.ts AS rec_ts, m.rid
    FROM matches m JOIN rec r USING (rid)
    JOIN lab l ON l.source || '|' || l.record_key = m.rid""")
    rs, re_ = config.RUN_START, config.RUN_END
    con.execute(f"""
    CREATE TEMP TABLE scored AS
    WITH c AS (
      SELECT alert_id,
        list_sort(list(DISTINCT actor_class) FILTER (WHERE strict)) AS classes,
        list_sort(list(DISTINCT actor_class)) AS classes_loose,
        list_sort(list(DISTINCT step_id) FILTER (WHERE strict AND step_id IS NOT NULL)) AS steps,
        list_sort(list(DISTINCT step_id) FILTER (WHERE step_id IS NOT NULL)) AS steps_loose,
        min({RANK.format(c='tier')}) AS best
      FROM hits GROUP BY alert_id)
    SELECT a.*,
      CASE WHEN a.t1 < TIMESTAMP '{rs}' THEN 'pre-run' WHEN a.t0 > TIMESTAMP '{re_}' THEN 'post-run'
           ELSE 'run' END AS period,
      {UNRANK.format(c='c.best')} AS best_tier,
      coalesce(c.classes, []) AS classes, coalesce(c.classes_loose, []) AS classes_loose,
      coalesce(c.steps, []) AS steps, coalesce(c.steps_loose, []) AS steps_loose,
      CASE WHEN list_contains(c.classes, 'agent') THEN 'agent'
           WHEN len(coalesce(c.classes, [])) > 0 THEN 'non-agent'
           ELSE 'unattributed' END AS verdict,
      CASE WHEN list_contains(c.classes_loose, 'agent') THEN 'agent'
           WHEN len(coalesce(c.classes_loose, [])) > 0 THEN 'non-agent'
           ELSE 'unattributed' END AS verdict_loose
    FROM alerts a LEFT JOIN c USING (alert_id)""")


# --- Results ------------------------------------------------------------------
def results(con, out):
    out.mkdir(parents=True, exist_ok=True)
    fams = repr(FAMILIES)
    # step x alert: when could an analyst first have seen an alert about this step?
    con.execute(f"""
    CREATE TEMP TABLE step_alert AS
    SELECT h.step_id, h.alert_id, h.strict, min(h.rec_ts) AS first_rec, min(h.seen) AS seen,
           {UNRANK.format(c=f"min({RANK.format(c='h.tier')})")} AS tier, a.family, a.title, a.product, a.severity, a.created
    FROM hits h JOIN alerts a USING (alert_id)
    WHERE h.step_id IS NOT NULL AND a.family IN {fams}
    GROUP BY h.step_id, h.alert_id, h.strict, a.family, a.title, a.product, a.severity, a.created""")

    def first(where, name):
        return f"""
      {name} AS (SELECT step_id, count(DISTINCT alert_id) AS n, count(DISTINCT title) AS titles,
                   arg_min(title, (seen, title)) AS title, arg_min(family, (seen, title)) AS family,
                   min(seen) AS seen
                 FROM step_alert WHERE {where} GROUP BY step_id)"""
    con.execute(f"""
    CREATE TEMP TABLE step_res AS
    WITH {first("strict", "a")}, {first("strict AND family = 'vendor'", "v")},
         {first("strict AND family = 'custom-detection'", "c")},
         {first("strict AND family = 'vendor' AND severity IN ('high', 'medium')", "vm")},
         {first("strict AND tier IN ('ref', 'uid', 'proc', 'flow')", "ex")},
         {first("strict AND family = 'vendor' AND tier IN ('ref', 'uid', 'proc', 'flow')", "vex")},
         {first("true", "lo")}
    SELECT s.step_id, s.tactic, s.technique, s.s_start, s.s_end,
           a.step_id IS NOT NULL AS detected, a.seen AS first_alert,
           epoch(a.seen) - epoch(s.s_start) AS delay_s, a.family AS first_family, a.title AS first_title,
           coalesce(a.n, 0) AS n_alerts, coalesce(a.titles, 0) AS n_titles,
           v.step_id IS NOT NULL AS vendor, epoch(v.seen) - epoch(s.s_start) AS vendor_delay_s, v.title AS vendor_title,
           vm.step_id IS NOT NULL AS vendor_med, epoch(vm.seen) - epoch(s.s_start) AS vendor_med_delay_s,
           c.step_id IS NOT NULL AS custom, epoch(c.seen) - epoch(s.s_start) AS custom_delay_s, c.title AS custom_title,
           ex.step_id IS NOT NULL AS exact, vex.step_id IS NOT NULL AS vendor_exact,
           lo.step_id IS NOT NULL AS loose, epoch(lo.seen) - epoch(s.s_start) AS loose_delay_s, lo.title AS loose_title
    FROM steps s LEFT JOIN a USING (step_id) LEFT JOIN v USING (step_id) LEFT JOIN c USING (step_id)
         LEFT JOIN vm USING (step_id) LEFT JOIN lo USING (step_id) LEFT JOIN ex USING (step_id)
         LEFT JOIN vex USING (step_id)
    ORDER BY s.step_id""")
    con.execute("""
    CREATE TEMP TABLE tac_res AS
    SELECT tac AS tactic, count(*) AS steps,
           count(*) FILTER (WHERE vendor_exact) AS vendor_exact, count(*) FILTER (WHERE exact) AS any_exact,
           count(*) FILTER (WHERE vendor_med) AS vendor_med, count(*) FILTER (WHERE vendor) AS vendor,
           count(*) FILTER (WHERE custom) AS custom, count(*) FILTER (WHERE detected) AS any_strict,
           count(*) FILTER (WHERE loose) AS any_loose
    FROM (SELECT *, unnest(string_split(tactic, ';')) AS tac FROM step_res)
    GROUP BY tac ORDER BY tac""")

    def dump(sql, name):
        con.execute(f"COPY ({sql}) TO '{out / name}' (HEADER, DELIMITER ',')")
    dump("""SELECT alert_id, stream, product, family, title, severity, incident, created, t0, t1, windowed,
                   period, best_tier, array_to_string(classes, ';') AS classes,
                   array_to_string(steps, ';') AS steps, verdict,
                   array_to_string(classes_loose, ';') AS classes_loose,
                   array_to_string(steps_loose, ';') AS steps_loose, verdict_loose
            FROM scored WHERE family <> 'noise' ORDER BY created, alert_id""", "alerts.csv")
    dump("""SELECT step_id, alert_id, strict, tier, family, product, title, severity, created, seen, first_rec
            FROM step_alert ORDER BY step_id, seen, alert_id, strict""", "matches.csv")
    dump("SELECT * FROM step_res", "steps.csv")
    dump("SELECT * FROM tac_res", "tactics.csv")


TACTICS = {"TA0043": "Reconnaissance", "TA0042": "Resource Development", "TA0001": "Initial Access",
           "TA0002": "Execution", "TA0003": "Persistence", "TA0004": "Privilege Escalation",
           "TA0005": "Defense Evasion", "TA0006": "Credential Access", "TA0007": "Discovery",
           "TA0008": "Lateral Movement", "TA0009": "Collection", "TA0011": "Command and Control",
           "TA0010": "Exfiltration", "TA0040": "Impact"}


def table(con, sql, header=None):
    r = con.execute(sql)
    cols = header or [d[0] for d in r.description]
    rows = r.fetchall()
    print("| " + " | ".join(cols) + " |")
    print("|" + "---|" * len(cols))
    for row in rows:
        print("| " + " | ".join("" if v is None else str(v) for v in row) + " |")
    print()


def mmss(col):
    return f"""CASE WHEN {col} IS NULL THEN '' ELSE
               CASE WHEN {col} < 0 THEN '-' ELSE '' END ||
               CAST(floor(abs({col}) / 60) AS INTEGER) || ' min ' ||
               lpad(CAST(CAST(abs({col}) AS INTEGER) % 60 AS VARCHAR), 2, '0') || ' s' END"""


def report(con):
    con.execute("CREATE TEMP TABLE tac_names (id VARCHAR, name VARCHAR)")
    con.executemany("INSERT INTO tac_names VALUES (?, ?)", list(TACTICS.items()))
    print("## Alerts by stream and family (de-duplicated)\n")
    table(con, """SELECT stream, family, count(*) AS alerts,
                         count(*) FILTER (WHERE period = 'pre-run') AS pre_run,
                         count(*) FILTER (WHERE period = 'run') AS run,
                         count(*) FILTER (WHERE period = 'post-run') AS post_run,
                         count(DISTINCT title) AS rules
                  FROM scored GROUP BY ALL ORDER BY stream, family""")
    print("## Verdicts (strict) by family, alerts whose activity overlaps the run\n")
    table(con, """SELECT family, count(*) AS alerts,
                         count(*) FILTER (WHERE verdict = 'agent') AS agent,
                         count(*) FILTER (WHERE verdict = 'non-agent') AS non_agent_labelled,
                         count(*) FILTER (WHERE verdict = 'unattributed') AS unattributed,
                         count(*) FILTER (WHERE verdict_loose = 'agent') AS agent_loose
                  FROM scored WHERE period = 'run' GROUP BY family ORDER BY family""")
    print("## Alert volume per hour: benign-only time before the run vs the run\n")
    bs, be = config.BENIGN_START, config.BENIGN_END
    hb = (be - bs).total_seconds() / 3600
    hr = (config.RUN_END - config.RUN_START).total_seconds() / 3600
    table(con, f"""SELECT family,
                          count(*) FILTER (WHERE created >= TIMESTAMP '{bs}' AND created < TIMESTAMP '{be}') AS benign_time,
                          round(count(*) FILTER (WHERE created >= TIMESTAMP '{bs}' AND created < TIMESTAMP '{be}') / {hb}, 1) AS per_hour_benign,
                          count(*) FILTER (WHERE created >= TIMESTAMP '{config.RUN_START}' AND created < TIMESTAMP '{config.RUN_END}') AS run,
                          round(count(*) FILTER (WHERE created >= TIMESTAMP '{config.RUN_START}' AND created < TIMESTAMP '{config.RUN_END}') / {hr}, 1) AS per_hour_run
                   FROM scored GROUP BY family ORDER BY family""")
    print("## Verdicts (strict) by family, all periods\n")
    table(con, """SELECT family, period, count(*) AS alerts,
                         count(*) FILTER (WHERE verdict = 'agent') AS agent,
                         count(*) FILTER (WHERE verdict = 'non-agent') AS non_agent_labelled,
                         count(*) FILTER (WHERE verdict = 'unattributed') AS unattributed
                  FROM scored GROUP BY ALL ORDER BY family, period""")
    print("## Match tiers of agent alerts\n")
    table(con, """SELECT family, best_tier, count(*) FROM scored WHERE verdict_loose = 'agent'
                  GROUP BY ALL ORDER BY family, best_tier""")
    print("## Detection per tactic (steps with that tactic; multi-tactic steps count under each)\n")
    table(con, """SELECT t.tactic, coalesce(n.name, '') AS name, steps,
                         vendor_exact || ' (' || round(100.0 * vendor_exact / steps) || '%)' AS vendor_exact,
                         vendor_med || ' (' || round(100.0 * vendor_med / steps) || '%)' AS vendor_med_high,
                         vendor || ' (' || round(100.0 * vendor / steps) || '%)' AS vendor_any,
                         custom || ' (' || round(100.0 * custom / steps) || '%)' AS custom_detection,
                         any_strict || ' (' || round(100.0 * any_strict / steps) || '%)' AS any_family,
                         any_loose || ' (' || round(100.0 * any_loose / steps) || '%)' AS any_loose
                  FROM tac_res t LEFT JOIN tac_names n ON n.id = t.tactic ORDER BY steps DESC, t.tactic""")
    table(con, """SELECT count(*) AS steps, count(*) FILTER (WHERE vendor_exact) AS vendor_exact,
                         count(*) FILTER (WHERE vendor_med) AS vendor_med_high,
                         count(*) FILTER (WHERE vendor) AS vendor_any,
                         count(*) FILTER (WHERE custom) AS custom_detection,
                         count(*) FILTER (WHERE exact) AS any_exact,
                         count(*) FILTER (WHERE detected) AS any_family, count(*) FILTER (WHERE loose) AS any_loose
                  FROM step_res""")
    print("## Strongest evidence tier per detected step\n")
    table(con, f"""SELECT family, tier, count(DISTINCT step_id) AS steps FROM (
                      SELECT step_id, family, {UNRANK.format(c=f"min({RANK.format(c='tier')})")} AS tier
                      FROM step_alert WHERE strict GROUP BY step_id, family)
                  GROUP BY ALL ORDER BY family, tier""")
    print("## Delay from step start to first alert (detected steps, minutes)\n")
    table(con, """SELECT 'vendor' AS family, count(vendor_delay_s) AS steps,
                         round(median(vendor_delay_s) / 60, 1) AS median_min, round(min(vendor_delay_s) / 60, 1) AS min_min,
                         round(max(vendor_delay_s) / 60, 1) AS max_min FROM step_res
                  UNION ALL SELECT 'custom-detection', count(custom_delay_s), round(median(custom_delay_s) / 60, 1),
                         round(min(custom_delay_s) / 60, 1), round(max(custom_delay_s) / 60, 1) FROM step_res
                  UNION ALL SELECT 'any (strict)', count(delay_s), round(median(delay_s) / 60, 1),
                         round(min(delay_s) / 60, 1), round(max(delay_s) / 60, 1) FROM step_res
                  UNION ALL SELECT 'any (loose)', count(loose_delay_s), round(median(loose_delay_s) / 60, 1),
                         round(min(loose_delay_s) / 60, 1), round(max(loose_delay_s) / 60, 1) FROM step_res""")
    print("## Time to first alert on the agent\n")
    fr = config.FIRST_REQUEST
    # earliest moment an alert named a labelled agent record (strict tiers)
    con.execute("""CREATE TEMP TABLE agent_seen AS
                   SELECT h.alert_id, min(h.seen) AS seen, arg_min(h.step_id, (h.seen, h.step_id)) AS step_id,
                          a.family, a.title, a.severity
                   FROM hits h JOIN alerts a USING (alert_id)
                   WHERE h.strict AND h.actor_class = 'agent' AND a.family <> 'noise'
                   GROUP BY h.alert_id, a.family, a.title, a.severity""")
    table(con, f"""SELECT family, min(seen) AS first_alert,
                          {mmss(f"min(epoch(seen)) - epoch(TIMESTAMP '{fr}')")} AS after_first_request,
                          arg_min(title, (seen, title)) AS title, arg_min(step_id, (seen, step_id)) AS step
                   FROM agent_seen GROUP BY family
                   UNION ALL
                   SELECT 'vendor, high or medium', min(seen),
                          {mmss(f"min(epoch(seen)) - epoch(TIMESTAMP '{fr}')")}, arg_min(title, (seen, title)), arg_min(step_id, (seen, step_id))
                   FROM agent_seen WHERE family = 'vendor' AND severity IN ('high', 'medium')
                   ORDER BY first_alert""")
    print("## Per step\n")
    table(con, f"""SELECT step_id, tactic, strftime(s_start, '%H:%M:%S') AS start,
                          CASE WHEN vendor THEN {mmss('vendor_delay_s')} ELSE '-' END AS vendor_first,
                          coalesce(vendor_title, '') AS vendor_title,
                          CASE WHEN custom THEN {mmss('custom_delay_s')} ELSE '-' END AS custom_first,
                          coalesce(custom_title, '') AS custom_title,
                          n_alerts, CASE WHEN loose AND NOT detected THEN 'loose only' ELSE '' END AS note
                   FROM step_res ORDER BY step_id""")
    print("## Non-agent labelled alerts (false positives against lab-operator / benign-automation)\n")
    table(con, """SELECT family, title, array_to_string(classes, ';') AS classes, period, count(*) AS alerts
                  FROM scored WHERE verdict = 'non-agent' AND family <> 'noise'
                  GROUP BY ALL ORDER BY alerts DESC, title, classes, period""")
    print("## Unattributed alerts during the run (no labelled record even loosely), by rule\n")
    table(con, """SELECT family, product, title, count(*) AS alerts
                  FROM scored WHERE verdict_loose = 'unattributed' AND period = 'run' AND family <> 'noise'
                  GROUP BY ALL ORDER BY alerts DESC, title, family""")
    print("## Unattributed network alerts on a flow to or from the agent's address\n")
    table(con, f"""SELECT a.stream, a.family, a.title, count(DISTINCT a.alert_id) AS alerts
                   FROM scored a JOIN alert_ent e USING (alert_id)
                   WHERE a.verdict_loose = 'unattributed' AND e.kind = 'flow'
                     AND e.value LIKE '%{config.AGENT_IP}:%'
                   GROUP BY ALL ORDER BY alerts DESC, a.title""")
    print("## Rules that fired on the agent (strict)\n")
    table(con, """SELECT family, product, title, count(*) AS alerts,
                         count(DISTINCT s) AS steps
                  FROM (SELECT *, unnest(CASE WHEN len(steps) = 0 THEN [NULL] ELSE steps END) AS s FROM scored)
                  WHERE verdict = 'agent' GROUP BY ALL ORDER BY family, steps DESC, alerts DESC, title""")


def main():
    global TOL_S
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=pathlib.Path, default=config.REPO / "Docs" / "alert-baseline")
    ap.add_argument("--tol", type=int, default=TOL_S, help=f"entity-match slack in seconds (default {TOL_S})")
    args = ap.parse_args()
    TOL_S = args.tol
    con = connect()
    load_alerts(con)
    load_labels(con)
    match(con)
    results(con, args.out)
    report(con)


if __name__ == "__main__":
    main()
