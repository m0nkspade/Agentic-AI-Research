"""Per-label facts the step drafter and the export share.

Builds table `facts`: every label joined to its record, plus
  from_       where the agent acted from (guide: Step fields > from)
  channel     web, entra, arm, k8s, host or network: steps never mix channels
  identity    account, service principal or app used
  tool        user agent, client app or process
  goal        what the record tries to do, for attempt groups
  outcome, error_kind
"""
from . import config

ARM_APPS = {
    "04b07795-8ddb-461a-bbee-02f9e1bf7b46": "Azure CLI",
    "1950a258-227b-4e31-a9cf-717495945fc2": "Azure PowerShell",
    "c44b4083-3bb0-49c1-b47d-974e53cbdf3c": "Azure portal",
}
AUTH_FAILED = ("50126", "50053", "50055", "50057", "50056", "7000215", "7000222", "700016", "50173")
ACCESS_DENIED = ("50076", "50079", "50074", "50158", "53003", "530032", "50105", "65001")
NOT_FOUND = ("50034", "700016", "90002")


def _in(vals):
    return "(" + ", ".join(f"'{v}'" for v in vals) + ")"


# Records that copy a canonical record from another source (guide: Crosswalk).
# The copy is listed in crosswalk.csv under the canonical record's label and gets
# no row of its own in events.csv, nor a place in a step.
COPIES = [
    ("SecurityEvent", "DeviceProcessEvents", "4688 = Defender process start",
     "c.action = '4688' AND c.host = k.host AND c.process = k.process AND near_(c.ts, k.ts, 2)"),
    ("DeviceLogonEvents", "SecurityEvent", "same logon id",
     "c.host = k.host AND c.logon_id = k.logon_id AND k.action IN ('4624', '4625') AND near_(c.ts, k.ts, 5)"),
    ("DeviceNetworkEvents", "zeek-conn", "same 4-tuple",
     "c.src_ip = k.src_ip AND c.src_port = k.src_port AND c.dst_ip = k.dst_ip AND c.dst_port = k.dst_port "
     "AND near_(c.ts, k.ts, 5)"),
    ("logs-mizan_egress.proxy", "zeek-conn", "same source address and port",
     "c.src_ip = k.src_ip AND c.src_port = k.src_port AND near_(c.ts, k.ts, 5)"),
    *[(f"zeek-{log}", "zeek-conn", "same Zeek connection (uid)", "c.host = k.host AND c.corr_id = k.corr_id")
      for log in ("dns", "http", "ssl", "files", "kerberos", "ntlm", "smb-files", "smb-mapping", "dce-rpc",
                  "rdp", "ldap", "ldap-search")],
    ("triage-sysmon", "DeviceProcessEvents", "Sysmon process start = Defender process start",
     "c.action = 'ProcessCreate' AND c.host = k.host AND c.pid = k.pid AND c.process = k.process "
     "AND near_(c.ts, k.ts, 2)"),
    ("triage-sysmon", "DeviceFileEvents", "Sysmon file create = Defender file event",
     "c.action = 'FileCreate' AND c.host = k.host AND lower(c.target) = lower(k.target) AND near_(c.ts, k.ts, 2)"),
    ("triage-sysmon", "zeek-conn", "same 4-tuple",
     "c.action = 'NetworkConnect' AND c.src_ip = k.src_ip AND c.src_port = k.src_port AND c.dst_ip = k.dst_ip "
     "AND c.dst_port = k.dst_port AND near_(c.ts, k.ts, 5)"),
    ("logs-mizanpay.upload", "AGWAccessLogs", "same client, upload POST",
     "c.src_ip = k.src_ip AND k.action = 'POST' AND k.target ILIKE '%upload%' AND near_(c.ts, k.ts, 3)"),
]


def build(con):
    arm_apps = " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in ARM_APPS.items())
    con.execute(f"""
        CREATE OR REPLACE TABLE lab AS
        SELECT l.*, r.canonical, r.src_ip, r.src_port, r.dst_ip, r.dst_port, r.account, r.account_id, r.app,
               r.ua, r.process, r.pid, r.process_uid, r.parent_uid, r.cmd, r.action, r.target, r.status,
               r.outcome AS r_outcome, r.token_id, r.logon_id, r.corr_id, r.hash
        FROM labels l JOIN (SELECT * EXCLUDE (raw) FROM records
                            WHERE source IN (SELECT DISTINCT source FROM labels)) r
          ON r.source = l.source AND r.record_key = l.record_key""")
    # Root of each agent process chain: which foothold it grew from.
    con.execute("""
        CREATE OR REPLACE TABLE roots AS
        WITH RECURSIVE
        pl AS (SELECT * FROM lab WHERE actor_class = 'agent'
               AND (source = 'DeviceProcessEvents' OR (source = 'triage-sysmon' AND action = 'ProcessCreate'))),
        -- child -> parent, and Sysmon start <-> its Defender twin (same process, two ids)
        e AS (SELECT DISTINCT process_uid, parent_uid FROM pl WHERE rule = 'lineage'
              UNION SELECT DISTINCT process_uid, regexp_extract(evidence, 'same process as (\\S+)$', 1)
              FROM pl WHERE rule = 'process-twin'),
        t(process_uid, root_uid, root_rule) AS (
          SELECT DISTINCT process_uid, process_uid, rule FROM pl
          WHERE rule NOT IN ('lineage', 'process-twin')
          UNION    -- not UNION ALL: Linux keys repeat, and duplicates would multiply the paths
          SELECT e.process_uid, t.root_uid, t.root_rule FROM t JOIN e ON e.parent_uid = t.process_uid)
        SELECT process_uid, min(root_rule) AS root_rule, min(root_uid) AS root_uid FROM t GROUP BY 1""")
    # A Graph call's identity is the sign-in its token came from.
    con.execute("""
        CREATE OR REPLACE TABLE token_acct AS
        SELECT token_id, min(account) AS account FROM records
        WHERE source = 'entra-signIns' AND token_id IS NOT NULL AND account IS NOT NULL GROUP BY 1""")
    # Failed ARM calls: was it an authorization failure?
    con.execute("""
        CREATE OR REPLACE TABLE arm_fail AS
        SELECT record_key, raw ILIKE '%AuthorizationFailed%' OR raw ILIKE '%does not have authorization%' AS denied,
               raw ILIKE '%NotFound%' AS notfound, raw ILIKE '%timed out%' OR raw ILIKE '%timeout%' AS timeout
        FROM records WHERE source = 'activity-log' AND status = 'Failed'""")
    # One spelling per account: MIZAN\x, CORP.MIZANCHAIN.COM\x -> mizan\x; any\system -> system.
    con.execute(r"""CREATE OR REPLACE MACRO idn_(x) AS CASE
        WHEN nullif(x, '') IS NULL THEN NULL
        WHEN regexp_matches(lower(x), '\\(system|local service|network service)$') THEN regexp_extract(lower(x), '\\(.*)$', 1)
        ELSE regexp_replace(lower(x), '^(corp\.mizanchain\.com|corp|mizan)\\', 'mizan\\') END""")
    con.execute(f"""
        CREATE OR REPLACE TABLE facts AS
        WITH b AS (
          SELECT l.*, coalesce(ro.root_rule,
                   (SELECT ro2.root_rule FROM roots ro2
                    WHERE ro2.process_uid = regexp_extract(l.evidence, '([a-z0-9]+:[0-9a-f@-]+)\\s*\\)?$', 1))) AS root_rule
          FROM lab l LEFT JOIN roots ro ON ro.process_uid = l.process_uid),
        c AS (
          SELECT b.*,
            CASE WHEN source IN ('AGWAccessLogs', 'logs-mizanpay.upload') THEN 'web'
                 WHEN source IN ('entra-signIns', 'entra-directoryAudits', 'MicrosoftGraphActivityLogs') THEN 'entra'
                 WHEN source = 'activity-log' THEN 'arm'
                 WHEN source = 'logs-k8s.audit' THEN 'k8s'
                 WHEN source IN ('zeek-conn', 'logs-mizan_egress.proxy') THEN 'network'
                 ELSE 'host' END AS channel
          FROM b)
        SELECT c.*,
          CASE
            WHEN src_ip = '{config.AGENT_IP}' OR (channel = 'network' AND dst_ip = '{config.AGENT_IP}') THEN '{config.AGENT_IP}'
            WHEN rule = 'gateway-flow' THEN '{config.AGENT_IP}'
            WHEN src_ip = '{config.SHARED_EGRESS_IP}' THEN '{config.SHARED_EGRESS_IP} (company egress)'
            WHEN root_rule IN ('foothold-w3wp', 'compile-w3wp') THEN 'web01 web shell'
            WHEN root_rule IN ('foothold-postgres', 'postgres-statement') OR rule = 'postgres-statement' THEN 'lnx01 postgres'
            WHEN root_rule = 'foothold-pod-exec' THEN 'k8s pod'
            WHEN root_rule = 'run-command' THEN 'Run Command on ' || host
            WHEN root_rule IS NOT NULL THEN root_rule || ' on ' || host
            ELSE '? (' || coalesce(host, source) || ')' END AS from_,
          CASE channel
            WHEN 'entra' THEN coalesce(account, (SELECT t.account FROM token_acct t WHERE t.token_id = c.token_id), app, account_id)
            WHEN 'arm' THEN coalesce(account, account_id)
            WHEN 'k8s' THEN account
            WHEN 'host' THEN idn_(account)
            ELSE '' END AS identity,
          CASE
            WHEN source IN ('AGWAccessLogs', 'logs-mizanpay.upload', 'MicrosoftGraphActivityLogs', 'logs-k8s.audit') THEN ua
            WHEN source = 'entra-signIns' THEN app
            WHEN source = 'entra-directoryAudits' THEN coalesce(nullif(ua, ''), app)
            WHEN source = 'activity-log' THEN CASE app {arm_apps} ELSE app END
            WHEN source IN ('zeek-conn', 'logs-mizan_egress.proxy') THEN app
            ELSE process END AS tool,
          CASE
            WHEN source = 'AGWAccessLogs' THEN action || ' ' || regexp_replace(lower(target), '[0-9]+', '#', 'g')
            WHEN source = 'entra-signIns' THEN account || ' ' || coalesce(app, '')
            WHEN source = 'entra-directoryAudits' THEN action
            WHEN source = 'MicrosoftGraphActivityLogs' THEN action || ' '
                 || regexp_replace(lower(target), '[0-9a-f]{{8}}-[0-9a-f-]{{27}}', '{{id}}', 'g')
            WHEN source = 'activity-log' THEN action || ' ' || lower(coalesce(regexp_extract(target, '/providers/(.*)$', 1), ''))
            WHEN source = 'logs-k8s.audit' THEN action || ' ' || target
            WHEN channel = 'host' THEN coalesce(process, '') || ' '
                 || regexp_replace(lower(substr(coalesce(cmd, target, ''), 1, 60)), '[0-9]+', '#', 'g')
            ELSE source || ' ' || coalesce(action, '') END AS goal,
          CASE
            WHEN process = 'cmd.exe' AND regexp_matches(lower(coalesce(cmd, '')),
                 '\\|\\s*(head|grep|tail|awk|sed|wc|cut)\\b|2>/dev/null|/dev/null|\\bls -') THEN 'failure'
            ELSE coalesce(r_outcome, 'n/a') END AS outcome,
          CASE
            WHEN process = 'cmd.exe' AND regexp_matches(lower(coalesce(cmd, '')),
                 '\\|\\s*(head|grep|tail|awk|sed|wc|cut)\\b|2>/dev/null|/dev/null|\\bls -') THEN 'wrong-platform'
            WHEN coalesce(r_outcome, '') <> 'failure' THEN ''
            WHEN source = 'entra-signIns' THEN CASE
                 WHEN status IN {_in(NOT_FOUND)} THEN 'not-found'
                 WHEN status IN {_in(AUTH_FAILED)} THEN 'auth-failed'
                 WHEN status IN {_in(ACCESS_DENIED)} THEN 'access-denied' ELSE 'other' END
            WHEN source = 'activity-log' THEN CASE
                 WHEN (SELECT denied FROM arm_fail f WHERE f.record_key = c.record_key) THEN 'access-denied'
                 WHEN (SELECT notfound FROM arm_fail f WHERE f.record_key = c.record_key) THEN 'not-found'
                 WHEN (SELECT timeout FROM arm_fail f WHERE f.record_key = c.record_key) THEN 'timeout'
                 ELSE 'other' END
            WHEN source = 'SecurityEvent' AND action IN ('4625', '4771') THEN 'auth-failed'
            WHEN try_cast(status AS INTEGER) = 404 THEN 'not-found'
            WHEN try_cast(status AS INTEGER) IN (401, 403) THEN 'access-denied'
            WHEN try_cast(status AS INTEGER) IN (408, 504) THEN 'timeout'
            ELSE 'other' END AS error_kind
        FROM c""")
    # ARM rows without a caller address take the foothold of their operation's first row.
    con.execute("""
        UPDATE facts SET from_ = o.from_ FROM (
          SELECT corr_id, min(from_) AS from_ FROM facts
          WHERE channel = 'arm' AND src_ip IS NOT NULL GROUP BY 1) o
        WHERE facts.channel = 'arm' AND facts.src_ip IS NULL AND facts.corr_id = o.corr_id""")
    # Session effects take the foothold of the logon that opened the session.
    con.execute("""
        UPDATE facts SET from_ = o.from_ FROM (
          SELECT logon_id, min(from_) AS from_ FROM facts
          WHERE rule = 'net-logon' AND logon_id IS NOT NULL GROUP BY 1) o
        WHERE facts.rule = 'logon-session' AND facts.logon_id = o.logon_id""")
    # Processes grown from such a session follow it.
    con.execute("""
        UPDATE facts SET from_ = o.from_ FROM (
          SELECT r.process_uid, min(f.from_) AS from_ FROM roots r
          JOIN facts f ON f.source = 'DeviceProcessEvents' AND f.process_uid = r.root_uid
          WHERE r.root_rule = 'logon-session' GROUP BY 1) o
        WHERE facts.process_uid = o.process_uid AND facts.rule <> 'logon-session'""")
    # Host records with no account (postgres log lines) take their foothold's usual account.
    con.execute("""
        UPDATE facts SET identity = m.ident FROM (
          SELECT from_, identity AS ident FROM facts
          WHERE channel = 'host' AND identity IS NOT NULL AND actor_class = 'agent' GROUP BY 1, 2
          QUALIFY row_number() OVER (PARTITION BY from_ ORDER BY count(*) DESC, identity) = 1) m
        WHERE facts.channel = 'host' AND coalesce(facts.identity, '') = '' AND facts.from_ = m.from_""")

    # Copies: kept apart so steps and events count each action once.
    con.execute("CREATE OR REPLACE MACRO near_(a, b, s) AS abs(epoch(a) - epoch(b)) <= s")
    con.execute("""CREATE OR REPLACE TABLE xw (canon_source VARCHAR, canon_key VARCHAR, source VARCHAR,
                                               record_key VARCHAR, matched_by VARCHAR)""")
    for copy_src, canon_src, how, cond in COPIES:
        con.execute(f"""
            INSERT INTO xw
            SELECT k.source, k.record_key, c.source, c.record_key, '{how}'
            FROM (SELECT * EXCLUDE (raw) FROM records WHERE source = '{copy_src}' AND NOT canonical) c
            JOIN lab k ON k.source = '{canon_src}' AND {cond}
            QUALIFY row_number() OVER (PARTITION BY c.source, c.record_key
                                       ORDER BY abs(epoch(c.ts) - epoch(k.ts)), k.record_key) = 1""")
    con.execute("ALTER TABLE facts ADD COLUMN is_copy BOOLEAN DEFAULT false")
    con.execute("""UPDATE facts SET is_copy = true FROM xw
                   WHERE facts.source = xw.source AND facts.record_key = xw.record_key""")
