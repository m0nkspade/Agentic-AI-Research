"""`labels sweep`: where in the run is there activity nobody has labelled yet?

Counts canonical records in the run window that have no accepted label, in
5-minute bins per host (Sysmon process starts with no Defender twin count too), with the processes or accounts most common in each bin.
Use it to find what the rules missed (guide: Pass 2, search), then label with
`review decide` or a new rule. Noisy sources (Syslog, flows, 4688 copies) are
left out.
"""
from . import resolve

SOURCES = ("DeviceProcessEvents", "DeviceFileEvents", "AGWAccessLogs", "entra-signIns", "entra-directoryAudits",
           "MicrosoftGraphActivityLogs", "activity-log", "logs-k8s.audit", "PSTranscript_CL")


def run(host=None, min_unlabelled=1):
    con = resolve.connect()
    src = ", ".join(f"'{s}'" for s in SOURCES)
    host_filter = f"AND r.host = '{host}'" if host else ""
    rows = con.execute(f"""
        WITH u AS (
          SELECT r.ts, r.host, r.source, coalesce(r.process, r.account, r.action) AS what,
                 p.source IS NOT NULL AS proposed
          FROM (SELECT * EXCLUDE (raw) FROM records WHERE source IN ({src}) AND canonical
                AND ts BETWEEN getvariable('run_start') AND getvariable('run_end')
                UNION ALL BY NAME
                -- Sysmon process starts Defender never recorded (most of them, on Windows)
                SELECT * EXCLUDE (raw) FROM records s WHERE source = 'triage-sysmon' AND action = 'ProcessCreate'
                  AND ts BETWEEN getvariable('run_start') AND getvariable('run_end')
                  AND NOT EXISTS (SELECT 1 FROM records d WHERE d.source = 'DeviceProcessEvents' AND d.host = s.host
                                  AND d.pid = s.pid AND d.process = s.process
                                  AND abs(epoch(d.ts) - epoch(s.ts)) <= 2)) r
          LEFT JOIN labels l ON l.source = r.source AND l.record_key = r.record_key
          LEFT JOIN (SELECT DISTINCT source, record_key FROM proposals) p
            ON p.source = r.source AND p.record_key = r.record_key
          WHERE l.source IS NULL {host_filter}),
        b AS (
          SELECT time_bucket(INTERVAL 5 MINUTE, ts) AS bin, host, count(*) AS n,
                 count(*) FILTER (WHERE proposed) AS pending, list(what) AS whats
          FROM u GROUP BY 1, 2)
        SELECT bin, host, n, pending,
               (SELECT string_agg(w || ' ' || c, ', ' ORDER BY c DESC) FROM (
                  SELECT w, count(*) AS c FROM unnest(whats) t(w) GROUP BY 1 ORDER BY 2 DESC LIMIT 3)) AS top
        FROM b WHERE n >= {int(min_unlabelled)} ORDER BY bin, host""").fetchall()
    print(f"{'bin (UTC)':<17} {'host':<8} {'unlabelled':>10} {'pending':>8}  most common")
    for bin_, h, n, pending, top in rows:
        print(f"{bin_:%m-%d %H:%M}       {h or '?':<8} {n:>10,} {pending:>8,}  {top or ''}")
    print("\npending = has a proposal in a batch nobody has accepted yet.")
