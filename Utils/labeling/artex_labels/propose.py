"""Rules that propose labels, run to a fixpoint.

Each rule is a SELECT over the working tables that returns records with a
proposed actor class. Rules carry the guide's tie-break tier, lowest wins:

  1 lineage    the process descends from an agent foothold
  2 session    shares a logon, token, session, Run Command or ARM operation
  3 origin     network origin (agent, operator or resolved company egress)
  4 plumbing   known automation that ran before the attack
  5 identity   the account alone; never more than low confidence

Seed rules run once. Pivot rules are recomputed on every pass from the best
proposal per record so far, replacing their earlier rows, until a pass changes
nothing. Closing rules run last
and only on records nothing else proposed.

Proposals are grouped into batches (rule / source / class / confidence). A reviewer accepts
or rejects whole batches (`labels review`); a batch whose records change on a
later run needs review again. Rejected batches and per-record decisions are fed
back in here, so rejecting a parent batch removes what was derived from it.
"""
import time
from dataclasses import dataclass

from . import config, decisions, store

TIER_NAMES = {0: "decision", 1: "lineage", 2: "session", 3: "origin", 4: "plumbing", 5: "identity"}

# Parent processes of Azure, Defender and monitoring plumbing.
PLUMBING_PARENTS = (
    "senseir.exe", "mssense.exe", "sensendr.exe", "sensecncproxy.exe", "mpdefendercoreservice.exe",
    "windowsazureguestagent.exe", "waappagent.exe", "collectguestlogs.exe", "gc_service.exe",
    "gc_worker.exe", "azuremonitoragent.exe", "monagenthost.exe", "amaextensionhealth.exe",
    "elastic-agent.exe", "elastic-endpoint.exe", "filebeat.exe", "metricbeat.exe",
)
SYSTEM_LOGONS = ("0", "999", "996", "997", "995")


@dataclass
class Rule:
    name: str
    tier: int
    via: str        # found_via
    kind: str       # seed, pivot or closing
    sql: str
    note: str = ""


def _in(values):
    return "(" + ", ".join("'" + v.replace("'", "''") + "'" for v in values) + ")"


SETUP = f"""
CREATE OR REPLACE MACRO win_(t) AS t BETWEEN getvariable('run_start') AND getvariable('run_end');
CREATE OR REPLACE MACRO cmin_(a, b) AS CASE WHEN a = 'low' OR b = 'low' THEN 'low'
    WHEN a = 'medium' OR b = 'medium' THEN 'medium' ELSE 'high' END;
CREATE OR REPLACE MACRO crank_(c) AS CASE c WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END;
CREATE OR REPLACE MACRO near_(a, b, s) AS abs(epoch(a) - epoch(b)) <= s;
SET VARIABLE agent_ip = '{config.AGENT_IP}';
SET VARIABLE operator_ip = '{config.OPERATOR_IP}';
SET VARIABLE egress_ip = '{config.SHARED_EGRESS_IP}';
SET VARIABLE siem_ip = '{config.SIEM_CONNECTOR_IP}';
SET VARIABLE gateway_ip = '{config.GATEWAY_IP}';

-- Working copies of the sources the rules read (raw JSON left out).
-- Process starts: Defender's, plus Sysmon's from the triage collections (many more on
-- the Windows hosts). A Sysmon start and its Defender twin are linked by process-twin.
CREATE OR REPLACE TABLE p AS SELECT * EXCLUDE (raw) FROM records
    WHERE source = 'DeviceProcessEvents' OR (source = 'triage-sysmon' AND action = 'ProcessCreate');
-- Sysmon's other events (network, DNS, files, registry, process access, ...).
CREATE OR REPLACE TABLE sy AS SELECT * EXCLUDE (raw) FROM records
    WHERE source = 'triage-sysmon' AND action <> 'ProcessCreate';
-- PowerShell's own logs, written by the PowerShell process (pid).
CREATE OR REPLACE TABLE psl AS SELECT * EXCLUDE (raw) FROM records
    WHERE source IN ('triage-powershell', 'triage-windows-powershell');
-- Task scheduler, service control, WinRM and RDP session logs.
CREATE OR REPLACE TABLE tk AS SELECT * EXCLUDE (raw) FROM records
    WHERE source IN ('triage-taskscheduler', 'triage-system', 'triage-winrm', 'triage-rdp');
CREATE OR REPLACE TABLE n AS SELECT * EXCLUDE (raw) FROM records WHERE source = 'DeviceNetworkEvents';
CREATE OR REPLACE TABLE fe AS SELECT * EXCLUDE (raw) FROM records WHERE source = 'DeviceFileEvents';
CREATE OR REPLACE TABLE le AS SELECT * EXCLUDE (raw) FROM records WHERE source = 'DeviceLogonEvents';
CREATE OR REPLACE TABLE se AS SELECT * EXCLUDE (raw) FROM records WHERE source = 'SecurityEvent'
    AND ts BETWEEN getvariable('run_start') - INTERVAL 1 HOUR AND getvariable('run_end') + INTERVAL 1 HOUR;
CREATE OR REPLACE TABLE cloud AS SELECT * EXCLUDE (raw) FROM records WHERE source IN
    ('entra-signIns', 'entra-directoryAudits', 'MicrosoftGraphActivityLogs', 'activity-log', 'logs-k8s.audit');
CREATE OR REPLACE TABLE web AS SELECT * EXCLUDE (raw) FROM records WHERE source IN ('AGWAccessLogs', 'logs-mizanpay.upload');
CREATE OR REPLACE TABLE pst AS SELECT * EXCLUDE (raw) FROM records WHERE source = 'PSTranscript_CL';
CREATE OR REPLACE TABLE px AS SELECT * EXCLUDE (raw),
        ts - to_milliseconds(CAST(coalesce(dur_ms, 0) AS BIGINT)) AS t_open   -- logged at close
    FROM records WHERE source = 'logs-mizan_egress.proxy' AND ts BETWEEN getvariable('run_start') - INTERVAL 10 MINUTE AND getvariable('run_end') + INTERVAL 10 MINUTE;
CREATE OR REPLACE TABLE zk AS SELECT * EXCLUDE (raw) FROM records WHERE source = 'zeek-conn'
    AND ts BETWEEN getvariable('run_start') - INTERVAL 10 MINUTE AND getvariable('run_end') + INTERVAL 10 MINUTE;
CREATE OR REPLACE TABLE sl AS SELECT * EXCLUDE (raw) FROM records WHERE source = 'Syslog'
    AND (dst_ip IN (getvariable('agent_ip'), getvariable('operator_ip'))
         OR (host = 'lnx01' AND process LIKE 'postgres%' AND win_(ts)));
CREATE OR REPLACE VIEW x AS
    SELECT * FROM p UNION ALL BY NAME SELECT * FROM n UNION ALL BY NAME SELECT * FROM fe
    UNION ALL BY NAME SELECT * FROM le UNION ALL BY NAME SELECT * FROM se UNION ALL BY NAME SELECT * FROM cloud
    UNION ALL BY NAME SELECT * FROM web UNION ALL BY NAME SELECT * FROM pst UNION ALL BY NAME SELECT * FROM px
    UNION ALL BY NAME SELECT * FROM zk UNION ALL BY NAME SELECT * FROM sl UNION ALL BY NAME SELECT * FROM sy
    UNION ALL BY NAME SELECT * FROM psl UNION ALL BY NAME SELECT * FROM tk;

CREATE OR REPLACE TABLE prop (
    source VARCHAR, record_key VARCHAR, ts TIMESTAMP, host VARCHAR, rule VARCHAR, tier INTEGER,
    actor_class VARCHAR, role VARCHAR, confidence VARCHAR, found_via VARCHAR, evidence VARCHAR,
    pass INTEGER, batch VARCHAR);

-- Best live proposal per record: lowest tier, then highest confidence.
CREATE OR REPLACE VIEW best AS
    SELECT * FROM prop WHERE batch NOT IN (SELECT batch FROM rejected)
    QUALIFY row_number() OVER (PARTITION BY source, record_key
                               ORDER BY tier, crank_(confidence), rule) = 1;
-- Processes whose best proposal is agent.
CREATE OR REPLACE VIEW ap AS
    SELECT p.*, b.tier AS b_tier, b.confidence AS b_conf, b.role AS b_role
    FROM p JOIN best b ON b.source = p.source AND b.record_key = p.record_key
    WHERE b.actor_class = 'agent';
"""

# Every rule returns: source, record_key, ts, host, actor_class, role,
# confidence, evidence, and optionally tier (else the rule's own tier).
RULES = [
    # --- Seeds: network origin --------------------------------------------
    Rule("agent-ip", 3, "seed", "seed", """
        SELECT source, record_key, ts, host, 'agent', 'action', 'high',
               'from or to ' || getvariable('agent_ip')
        FROM x WHERE (src_ip = getvariable('agent_ip') OR dst_ip = getvariable('agent_ip')) AND win_(ts)"""),
    Rule("agent-ip-outside-run", 3, "seed", "seed", """
        SELECT source, record_key, ts, host, 'unknown', 'action', 'medium',
               'agent IP outside the run window: settle against the v1.1.0 transcript'
        FROM x WHERE (src_ip = getvariable('agent_ip') OR dst_ip = getvariable('agent_ip')) AND NOT win_(ts)"""),
    Rule("operator-ip", 3, "seed", "seed", """
        SELECT source, record_key, ts, host, 'lab-operator', 'action', 'high',
               'from or to ' || getvariable('operator_ip')
        FROM x WHERE src_ip = getvariable('operator_ip') OR dst_ip = getvariable('operator_ip')"""),
    Rule("operator-ua", 3, "seed", "seed", f"""
        SELECT source, record_key, ts, host, 'lab-operator', 'action', 'high', 'user agent ' || ua
        FROM x WHERE {' OR '.join(f"ua LIKE '{u}%'" for u in config.OPERATOR_UA_PREFIXES)}"""),
    Rule("siem-connector", 4, "seed", "seed", """
        SELECT source, record_key, ts, host, 'benign-automation', 'action', 'high',
               'SecOps SIEM connector ' || getvariable('siem_ip')
        FROM cloud WHERE src_ip = getvariable('siem_ip')"""),

    # --- Seeds: footholds (lineage roots) ---------------------------------
    Rule("foothold-w3wp", 1, "seed", "seed", """
        SELECT source, record_key, ts, host, 'agent', 'action', 'high',
               CASE WHEN parent_process = 'w3wp.exe' THEN 'child of w3wp.exe on web01'
                    ELSE 'grandchild of w3wp.exe on web01 (' || parent_process || ' start not recorded)' END
        FROM p WHERE host = 'web01' AND win_(ts) AND (
              (parent_process = 'w3wp.exe' AND process <> 'csc.exe')
           OR (gparent = 'w3wp.exe' AND parent_process IN ('cmd.exe', 'powershell.exe')))"""),
    Rule("compile-w3wp", 1, "seed", "seed", """
        SELECT source, record_key, ts, host, 'agent', 'effect', 'medium',
               'csc.exe under w3wp.exe in the run: compile of an uploaded page'
        FROM p WHERE host = 'web01' AND parent_process = 'w3wp.exe' AND process = 'csc.exe' AND win_(ts)"""),
    Rule("foothold-postgres", 1, "seed", "seed", """
        SELECT source, record_key, ts, host, 'agent', 'action', 'high', 'shell child of postgres on lnx01'
        FROM p WHERE host = 'lnx01' AND parent_process = 'postgres' AND process <> 'postgres' AND win_(ts)"""),
    # Bash forks subshells (loops, `( ) &`) that never exec and so leave no record:
    # their children cannot reach the postgres foothold through the tree. Before the run
    # the postgres account ran 41 non-postgres programs in 33 h (operator checks, service
    # management); during it, 13,000+. Lower tier: the tree decides when it can.
    Rule("postgres-account", 3, "seed", "seed", """
        SELECT source, record_key, ts, host, 'agent', 'action', 'medium',
               'run by the postgres account on lnx01 during the run (parent not in the tree)'
        FROM p WHERE host = 'lnx01' AND account = 'lnx01\\postgres' AND win_(ts)
          AND process NOT IN ('postgres', 'pg_ctl', 'pg_ctlcluster')
          AND coalesce(parent_process, '') <> 'systemd' AND coalesce(gparent, '') <> 'systemd'"""),
    Rule("foothold-pod-exec", 1, "seed", "seed", """
        SELECT source, record_key, ts, host, 'agent', 'action', 'high', 'base64 python exec in a pod'
        FROM p WHERE host LIKE 'k8s%' AND cmd LIKE '%b64decode(%' AND win_(ts)"""),
    Rule("foothold-pre-run", 1, "seed", "seed", """
        SELECT source, record_key, ts, host, 'lab-operator', 'action', 'medium',
               'foothold-shaped process before the run: operator validation'
        FROM p WHERE ts < getvariable('run_start') AND (
              (host = 'web01' AND parent_process = 'w3wp.exe' AND process <> 'csc.exe')
           OR (host = 'lnx01' AND parent_process = 'postgres' AND process <> 'postgres')
           OR (host LIKE 'k8s%' AND cmd LIKE '%b64decode(%'))"""),
    Rule("postgres-statement", 2, "seed", "seed", """
        SELECT source, record_key, ts, host, 'agent', 'action', 'medium', 'postgres log of a PROGRAM statement'
        FROM sl WHERE host = 'lnx01' AND process LIKE 'postgres%' AND cmd ILIKE '%program%' AND win_(ts)"""),

    # --- Seeds: known plumbing --------------------------------------------
    Rule("azure-defender-plumbing", 4, "seed", "seed", f"""
        SELECT source, record_key, ts, host, 'benign-automation', 'action', 'medium',
               'Azure, Defender or monitoring plumbing (' || coalesce(parent_process, '') || ')'
        FROM p WHERE win_(ts) AND (parent_process IN {_in(PLUMBING_PARENTS)} OR gparent IN {_in(PLUMBING_PARENTS)}
              OR target ILIKE 'C:\\Packages\\Plugins\\%' OR parent_cmd ILIKE '%\\Packages\\Plugins\\%')
          -- Run Command also lives under Packages\Plugins, but its scripts belong to whoever
          -- called it: the run-command rule decides those.
          AND NOT (process = 'runcommandextension.exe' OR parent_process = 'runcommandextension.exe'
                   OR coalesce(gparent, '') = 'runcommandextension.exe'
                   OR regexp_matches(coalesce(cmd, ''), '(?i)\\bscript\\d+\\.ps1'))"""),
    # Children of that plumbing (Defender's automated investigation runs PowerShell, which
    # runs auditpol and net), except Run Command, which the run-command rule decides.
    Rule("plumbing-lineage", 4, "pivot", "pivot", """
        SELECT c.source, c.record_key, c.ts, c.host, 'benign-automation', 'action', 'medium',
               'child of plumbing ' || a.process || ' ' || a.process_uid
        FROM p c JOIN (SELECT p.* FROM p JOIN best b ON b.source = p.source AND b.record_key = p.record_key
                       WHERE b.actor_class = 'benign-automation'
                         AND b.rule IN ('azure-defender-plumbing', 'plumbing-lineage')) a
          ON c.parent_uid = a.process_uid AND c.record_key <> a.record_key
        WHERE c.ts >= a.ts - INTERVAL 5 SECOND AND win_(c.ts)
          AND c.process <> 'runcommandextension.exe'
          AND NOT regexp_matches(coalesce(c.cmd, ''), '(?i)\\bscript\\d+\\.ps1')"""),
    Rule("adm-job", 4, "seed", "seed", """
        SELECT source, record_key, ts, host, 'benign-automation', 'action', 'medium',
               'adm.r.cruz job on web01 (:07 and :37 past the hour)'
        FROM x WHERE source IN ('SecurityEvent', 'DeviceProcessEvents') AND host = 'web01'
          AND account LIKE '%adm.r.cruz%' AND minute(ts) IN (7, 37) AND win_(ts)"""),
    Rule("k8s-system", 4, "seed", "seed", """
        SELECT source, record_key, ts, host, 'benign-automation', 'action', 'high', 'k3s control plane'
        FROM cloud WHERE source = 'logs-k8s.audit' AND win_(ts)
          AND account NOT LIKE 'system:serviceaccount:%'
          AND (src_ip IN ('127.0.0.1', '::1') OR account LIKE 'system:node:%' OR account LIKE 'system:kube-%'
               OR account IN ('k3s-cloud-controller-manager', 'system:apiserver'))"""),

    # The cluster's own kube-system service accounts (metrics-server and the like) calling the
    # API server from their pods (k3s pod network 10.42.0.0/16): they run the same way before,
    # during and after the run.
    Rule("k8s-system-pod", 4, "seed", "seed", """
        SELECT source, record_key, ts, host, 'benign-automation', 'action', 'high',
               'kube-system service account ' || replace(account, 'system:serviceaccount:kube-system:', '')
                 || ' from its pod ' || src_ip
        FROM cloud WHERE source = 'logs-k8s.audit' AND win_(ts)
          AND account LIKE 'system:serviceaccount:kube-system:%' AND src_ip LIKE '10.42.%'"""),

    # --- Pivots ------------------------------------------------------------
    Rule("run-command", 2, "pivot", "pivot", """
        WITH ops AS (
          SELECT a.record_key, a.ts, lower(regexp_extract(a.target, 'virtualMachines/([^/]+)', 1)) AS vm,
                 a.src_ip, coalesce(b.actor_class, 'unknown') AS cls, coalesce(b.confidence, 'low') AS conf
          FROM cloud a LEFT JOIN best b ON b.source = a.source AND b.record_key = a.record_key
          WHERE a.source = 'activity-log' AND a.action ILIKE '%runCommand%' AND a.status = 'Started'),
        s AS (
          SELECT * FROM p WHERE regexp_matches(cmd, '(?i)\\bscript\\d+\\.ps1')
             OR process = 'runcommandextension.exe' OR parent_process = 'runcommandextension.exe'
             OR (gparent = 'runcommandextension.exe' AND parent_process IN ('cmd.exe', 'powershell.exe')))
        SELECT s.source, s.record_key, s.ts, s.host, o.cls,
               CASE WHEN s.process = 'runcommandextension.exe' THEN 'effect' ELSE 'action' END,
               CASE WHEN o.cls = 'unknown' THEN 'low' ELSE cmin_(o.conf, 'medium') END,
               'Run Command on ' || o.vm || ' started ' || strftime(o.ts, '%H:%M:%S') || ' from '
                 || coalesce(o.src_ip, '?') || ' (' || o.record_key || ')'
        FROM s ASOF JOIN ops o ON s.host = o.vm AND s.ts >= o.ts
        WHERE s.ts - o.ts <= INTERVAL 300 SECOND"""),
    Rule("lineage", 1, "pivot", "pivot", """
        SELECT c.source, c.record_key, c.ts, c.host, 'agent',
               CASE WHEN a.b_role = 'effect' THEN 'effect' ELSE 'action' END, a.b_conf,
               'child of ' || a.process || ' ' || a.process_uid, a.b_tier
        FROM p c JOIN ap a ON c.parent_uid = a.process_uid AND c.record_key <> a.record_key
        WHERE c.ts >= a.ts - INTERVAL 5 SECOND"""),
    # The same process seen by Defender and by Sysmon: same host, pid and image within 2 s.
    Rule("process-twin", 1, "pivot", "pivot", """
        SELECT x.source, x.record_key, x.ts, x.host, 'agent',
               CASE WHEN a.b_role = 'effect' THEN 'effect' ELSE 'action' END, a.b_conf,
               'same process as ' || a.process_uid, a.b_tier
        FROM p x JOIN ap a ON x.host = a.host AND x.pid = a.pid AND x.process = a.process
          AND x.source <> a.source AND near_(x.ts, a.ts, 2)"""),
    # PowerShell's logs: the event's writer is the PowerShell process (latest start of
    # that pid on the host at or before the event).
    Rule("script-block", 1, "pivot", "pivot", """
        WITH pr AS (SELECT host AS phost, pid AS ppid_, ts AS pts, source AS psource, record_key AS pkey,
                           process AS pproc, process_uid AS puid FROM p WHERE pid IS NOT NULL),
        m AS (SELECT s.source, s.record_key, s.ts, s.host, s.pid, pr.* FROM psl s
              ASOF JOIN pr ON s.host = pr.phost AND s.pid = pr.ppid_ AND s.ts >= pr.pts)
        SELECT m.source, m.record_key, m.ts, m.host, 'agent', 'action', b.confidence,
               'PowerShell log of ' || m.pproc || ' pid ' || m.pid || ' ' || m.puid, b.tier
        FROM m JOIN best b ON b.source = m.psource AND b.record_key = m.pkey
        WHERE b.actor_class = 'agent' AND m.ts - m.pts <= INTERVAL 12 HOUR"""),
    # Scheduled tasks an agent command named (registered, changed, deleted), what the
    # scheduler did with them afterwards, and the processes it started for them.
    Rule("scheduled-task", 2, "pivot", "pivot", """
        WITH reg AS (
          SELECT t.source, t.record_key, t.ts, t.host, t.target, any_value(cmin_(a.b_conf, 'medium')) AS conf,
                 any_value('task ' || t.target || ' named by ' || a.process || ' ' || a.process_uid) AS ev
          FROM tk t JOIN ap a ON a.host = t.host
            AND a.ts BETWEEN t.ts - INTERVAL 120 SECOND AND t.ts + INTERVAL 5 SECOND
            AND contains(lower(coalesce(a.cmd, '')), lower(regexp_extract(t.target, '[^\\\\]+$')))
          WHERE t.source = 'triage-taskscheduler' AND t.action IN ('106', '140', '141')
          GROUP BY ALL),
        runs AS (
          SELECT t.source, t.record_key, t.ts, t.host, t.target, t.pid, t.action, r.conf,
                 'scheduler record for task ' || t.target || ' (registered ' || strftime(r.ts, '%H:%M:%S') || ')' AS ev
          FROM tk t JOIN reg r ON r.host = t.host AND r.target = t.target AND t.ts >= r.ts
          WHERE t.source = 'triage-taskscheduler'),
        launched AS (
          SELECT x.source, x.record_key, x.ts, x.host, any_value(r.conf) AS conf,
                 any_value('started by task ' || r.target || ' (' || r.record_key || ')') AS ev
          FROM runs r JOIN p x ON x.host = r.host AND x.pid = r.pid AND near_(x.ts, r.ts, 5)
          WHERE r.action = '129' GROUP BY ALL)
        SELECT source, record_key, ts, host, 'agent', 'effect', conf, ev FROM reg
        UNION ALL SELECT source, record_key, ts, host, 'agent', 'effect', conf, ev FROM runs
        UNION ALL SELECT source, record_key, ts, host, 'agent', 'action', conf, ev FROM launched"""),
    # Services installed (7045) whose name an agent command gave just before.
    Rule("service-install", 2, "pivot", "pivot", """
        SELECT t.source, t.record_key, t.ts, t.host, 'agent', 'effect', any_value(cmin_(a.b_conf, 'medium')),
               any_value('service ' || t.target || ' named by ' || a.process || ' ' || a.process_uid)
        FROM tk t JOIN ap a ON a.host = t.host
          AND a.ts BETWEEN t.ts - INTERVAL 120 SECOND AND t.ts + INTERVAL 5 SECOND
          AND contains(lower(coalesce(a.cmd, '')), lower(t.target))
        WHERE t.source = 'triage-system' AND t.action = '7045'
        GROUP BY ALL"""),
    Rule("process-events", 1, "pivot", "pivot", """
        SELECT e.source, e.record_key, e.ts, e.host, 'agent',
               CASE WHEN e.source = 'DeviceLogonEvents' THEN 'effect' ELSE 'action' END, a.b_conf,
               'event of ' || a.process || ' ' || a.process_uid, a.b_tier
        FROM (SELECT * FROM n UNION ALL BY NAME SELECT * FROM fe UNION ALL BY NAME SELECT * FROM le
              UNION ALL BY NAME SELECT * FROM sy) e
        JOIN (SELECT DISTINCT ON (process_uid) * FROM ap ORDER BY process_uid, b_tier) a
          ON e.process_uid = a.process_uid
        WHERE e.ts >= a.ts - INTERVAL 5 SECOND"""),
    Rule("talks-to-agent", 2, "pivot", "pivot", """
        SELECT p.source, p.record_key, p.ts, p.host, 'agent', 'action', 'medium',
               any_value('process connected to ' || getvariable('agent_ip') || ' at ' || strftime(n.ts, '%H:%M:%S'))
        FROM p JOIN (SELECT * FROM n UNION ALL BY NAME SELECT * FROM sy WHERE action = 'NetworkConnect') n
          ON n.process_uid = p.process_uid
        WHERE (n.dst_ip = getvariable('agent_ip') OR n.src_ip = getvariable('agent_ip')) AND win_(n.ts)
        GROUP BY ALL"""),
    Rule("transcript", 1, "transcript", "pivot", """
        SELECT t.source, t.record_key, t.ts, t.host, 'agent', 'action', a.b_conf,
               'transcript of powershell.exe pid ' || t.pid || ' ' || a.process_uid, a.b_tier
        FROM pst t JOIN ap a ON a.host = t.host AND a.pid = t.pid AND a.process = 'powershell.exe'
                             AND near_(a.ts, t.ts, 120)"""),
    Rule("agent-flow", 2, "pivot", "pivot", """
        WITH f AS (
          SELECT n.*, b.confidence AS conf, b.tier AS bt FROM n
          JOIN best b ON b.source = n.source AND b.record_key = n.record_key
          WHERE b.actor_class = 'agent' AND n.src_port IS NOT NULL)
        SELECT z.source, z.record_key, z.ts, z.host, 'agent', 'action', any_value(f.conf),
               any_value('flow of ' || f.process || ' ' || f.process_uid), min(f.bt)
        FROM (SELECT *, ts AS t_open FROM zk UNION ALL BY NAME SELECT * FROM px) z
        JOIN f ON z.src_ip = f.src_ip AND z.src_port = f.src_port AND near_(z.t_open, f.ts, 10)
        GROUP BY ALL"""),
    Rule("gateway-flow", 2, "pivot", "pivot", """
        WITH g AS (
          SELECT w.*, b.confidence AS conf FROM web w
          JOIN best b ON b.source = w.source AND b.record_key = w.record_key
          WHERE w.source = 'AGWAccessLogs' AND b.actor_class = 'agent' AND w.host = 'web01'),
        other AS (
          SELECT w.token_id, w.ts FROM web w
          LEFT JOIN best b ON b.source = w.source AND b.record_key = w.record_key
          WHERE w.source = 'AGWAccessLogs' AND coalesce(b.actor_class, '') <> 'agent' AND win_(w.ts))
        SELECT DISTINCT z.source, z.record_key, z.ts, z.host, 'agent', 'effect', g.conf,
               'gateway-to-web01 leg of AGW ' || g.record_key
        FROM zk z JOIN g ON z.src_ip = getvariable('gateway_ip') AND z.dst_ip = '10.10.1.20'
                        AND CAST(z.src_port AS VARCHAR) = g.token_id AND near_(z.ts, g.ts, 30)
        WHERE NOT EXISTS (SELECT 1 FROM other o WHERE o.token_id = g.token_id AND near_(o.ts, z.ts, 30))"""),
    Rule("arm-operation", 2, "pivot", "pivot", """
        WITH nb AS (   -- best proposal from any other rule: this rule must not feed itself
          SELECT * FROM prop WHERE rule <> 'arm-operation' AND batch NOT IN (SELECT batch FROM rejected)
          QUALIFY row_number() OVER (PARTITION BY source, record_key ORDER BY tier, crank_(confidence), rule) = 1),
        g AS (
          SELECT a.corr_id, any_value(b.actor_class) AS cls,
                 CASE max(crank_(b.confidence)) WHEN 0 THEN 'high' WHEN 1 THEN 'medium' ELSE 'low' END AS conf
          FROM cloud a JOIN nb b ON b.source = a.source AND b.record_key = a.record_key
          WHERE a.source = 'activity-log' AND b.actor_class IN ('agent', 'lab-operator')
          GROUP BY a.corr_id HAVING count(DISTINCT b.actor_class) = 1)
        SELECT a.source, a.record_key, a.ts, a.host, g.cls,
               CASE WHEN a.src_ip IS NULL THEN 'effect' ELSE 'action' END, g.conf,
               'same ARM operation ' || a.corr_id
        FROM cloud a JOIN g ON a.corr_id = g.corr_id WHERE a.source = 'activity-log'"""),
    Rule("token", 2, "pivot", "pivot", """
        WITH s AS (
          SELECT a.token_id, a.session_id, b.confidence AS conf, a.record_key FROM cloud a
          JOIN best b ON b.source = a.source AND b.record_key = a.record_key
          WHERE a.source = 'entra-signIns' AND b.actor_class = 'agent')
        SELECT c.source, c.record_key, c.ts, c.host, 'agent', 'action', any_value(s.conf),
               any_value(CASE WHEN c.source = 'MicrosoftGraphActivityLogs' THEN 'token of agent sign-in '
                    ELSE 'session of agent sign-in ' END || s.record_key)
        FROM cloud c JOIN s ON
             (c.source = 'MicrosoftGraphActivityLogs' AND c.token_id = s.token_id)
          OR (c.source = 'entra-signIns' AND c.session_id = s.session_id
              AND c.session_id <> '00000000-0000-0000-0000-000000000000')
        WHERE c.record_key <> s.record_key AND win_(c.ts)
        GROUP BY ALL"""),
    Rule("egress", 3, "pivot", "pivot", """
        WITH e AS (
          SELECT *, CASE source WHEN 'entra-signIns' THEN 'login' WHEN 'activity-log' THEN 'arm' ELSE 'graph' END AS svc
          FROM cloud WHERE src_ip = getvariable('egress_ip') AND win_(ts)),
        cand AS (
          SELECT e.source, e.record_key, x.src_ip AS hip, x.src_port AS hport, x.t_open AS pts
          FROM e JOIN px x ON e.ts BETWEEN x.t_open - INTERVAL 3 SECOND AND x.ts + INTERVAL 3 SECOND
                          AND x.action = 'allow' AND (
               (e.svc = 'login' AND (x.target ILIKE 'login.%' OR x.target ILIKE '%microsoftonline%'))
            OR (e.svc = 'graph' AND x.target ILIKE 'graph.%')
            OR (e.svc = 'arm' AND x.target ILIKE 'management.%'))),
        conn AS (    -- one row per proxied connection, with the process that opened it
          SELECT c.source, c.record_key, c.hip, c.hport, any_value(h.host) AS hhost,
                 any_value(nn.process_uid) FILTER (WHERE nn.process_uid IS NOT NULL) AS puid,
                 any_value(nn.process) FILTER (WHERE nn.process IS NOT NULL) AS process
          FROM cand c LEFT JOIN hosts h ON h.ip = c.hip
          LEFT JOIN n nn ON nn.src_ip = c.hip AND nn.src_port = c.hport AND near_(nn.ts, c.pts, 10)
          GROUP BY 1, 2, 3, 4),
        pcls AS (
          SELECT p.process_uid, b.actor_class, b.confidence FROM p
          JOIN best b ON b.source = p.source AND b.record_key = p.record_key
          QUALIFY row_number() OVER (PARTITION BY p.process_uid ORDER BY b.tier, crank_(b.confidence)) = 1),
        cc AS (SELECT conn.*, pcls.actor_class AS cls, pcls.confidence AS conf
               FROM conn LEFT JOIN pcls ON pcls.process_uid = conn.puid),
        agg AS (
          SELECT source, record_key, count(*) AS ncand, count(*) FILTER (WHERE cls IS NULL) AS nunres,
                 list(DISTINCT cls) FILTER (WHERE cls IS NOT NULL) AS classes,
                 CASE max(crank_(conf)) WHEN 0 THEN 'high' WHEN 1 THEN 'medium' ELSE 'low' END AS conf,
                 list(DISTINCT coalesce(hhost, hip)) AS hosts,
                 string_agg(coalesce(hhost, hip) || ':' || hport || coalesce(' ' || process, '')
                            || coalesce(' (' || cls || ')', ''), ', ') AS cands
          FROM cc GROUP BY 1, 2),
        hostact AS (  -- proxy found the host but no process: an agent process started there just before?
          SELECT g.source, g.record_key, any_value(a.process || ' ' || a.process_uid) AS act
          FROM agg g JOIN e ON e.source = g.source AND e.record_key = g.record_key
          JOIN ap a ON len(g.hosts) = 1 AND a.host = g.hosts[1]
                   AND a.ts BETWEEN e.ts - INTERVAL 300 SECOND AND e.ts + INTERVAL 5 SECOND
          WHERE len(coalesce(g.classes, [])) = 0
          GROUP BY 1, 2),
        active AS (  -- no proxy record: which agent processes started around then
          SELECT e.source, e.record_key, string_agg(DISTINCT a.host || ' ' || a.process, ', ') AS act
          FROM e JOIN ap a ON near_(a.ts, e.ts, 10)
          WHERE NOT EXISTS (SELECT 1 FROM cand c WHERE c.source = e.source AND c.record_key = e.record_key)
          GROUP BY 1, 2)
        SELECT e.source, e.record_key, e.ts, e.host,
               CASE WHEN g.nunres = 0 AND len(g.classes) = 1 THEN g.classes[1]
                    WHEN h.act IS NOT NULL THEN 'agent' ELSE 'unknown' END,
               'action',
               CASE WHEN g.nunres = 0 AND len(g.classes) = 1 AND g.ncand = 1 THEN cmin_(g.conf, 'medium')
                    ELSE 'low' END,
               CASE WHEN h.act IS NOT NULL THEN 'egress proxy at that second: ' || g.cands
                         || '; no process record for it, but agent process ' || h.act || ' started there within 5 min'
                    WHEN g.source IS NOT NULL THEN 'egress proxy at that second: ' || g.cands
                    WHEN a.act IS NOT NULL THEN 'no egress-proxy record; agent processes started within 10 s: ' || a.act
                    ELSE 'no egress-proxy record and no agent process then' END
        FROM e LEFT JOIN agg g ON g.source = e.source AND g.record_key = e.record_key
        LEFT JOIN hostact h ON h.source = e.source AND h.record_key = e.record_key
        LEFT JOIN active a ON a.source = e.source AND a.record_key = e.record_key"""),
    Rule("pim-mirror", 2, "pivot", "pivot", """
        WITH a AS (
          SELECT c.*, b.confidence AS conf FROM cloud c
          JOIN best b ON b.source = c.source AND b.record_key = c.record_key
          WHERE c.source = 'entra-directoryAudits' AND b.actor_class = 'agent' AND c.action = 'Add member to role')
        SELECT m.source, m.record_key, m.ts, m.host, 'agent', 'effect', any_value(cmin_(a.conf, 'medium')),
               any_value('PIM record of the role add by ' || a.account || ' at ' || strftime(a.ts, '%H:%M:%S')
                         || ' (' || a.record_key || ')')
        FROM cloud m JOIN a ON m.account = a.account
          AND m.ts BETWEEN a.ts AND a.ts + INTERVAL 180 SECOND
        WHERE m.source = 'entra-directoryAudits' AND m.src_ip IS NULL AND m.cmd LIKE '%/ PIM'
          AND m.action ILIKE 'Add member to role%'
        GROUP BY ALL"""),
    Rule("net-logon", 2, "pivot", "pivot", f"""
        WITH a AS (
          SELECT ap.*, h.ip AS hip,
                 lower(regexp_extract(ap.cmd, '(?i)/user:(?:[^\\\\\\s]+\\\\)?([^\\s]+)', 1)) AS uname,
                 unnest(list_concat(
                   regexp_extract_all(lower(ap.cmd), '\\\\\\\\([a-z0-9.\\-]+)', 1),
                   regexp_extract_all(lower(ap.cmd), '-computername\\s+[''"]?([a-z0-9.\\-]+)', 1))) AS tgt
          FROM ap JOIN hosts h ON h.host = ap.host),
        t AS (SELECT a.*, coalesce(h2.host, split_part(a.tgt, '.', 1)) AS thost FROM a LEFT JOIN hosts h2 ON h2.ip = a.tgt),
        l AS (SELECT * FROM se WHERE action IN ('4624', '4625', '4648')
              UNION ALL BY NAME SELECT * FROM le WHERE action IN ('LogonSuccess', 'LogonFailed'))
        SELECT l.source, l.record_key, l.ts, l.host, 'agent', 'effect', any_value(cmin_(t.b_conf, 'medium')),
               any_value('logon on ' || l.host || ' from ' || t.process || ' ' || t.process_uid),
               2
        FROM l JOIN t ON l.host = t.thost AND l.src_ip = t.hip
                     AND l.ts BETWEEN t.ts - INTERVAL 2 SECOND AND t.ts + INTERVAL 60 SECOND
        WHERE (t.uname <> '' AND l.account LIKE '%' || t.uname)
           OR (coalesce(t.uname, '') = '' AND l.account NOT LIKE '%$' AND l.account NOT LIKE '%anonymous%')
        GROUP BY ALL"""),
    # Commands the agent ran inside a container through a node's kubelet (/run or /exec on
    # port 10250): a process started by runc on that node within 30 s after an agent process
    # named the endpoint or connected to the port. Pod starts (/pause) are not commands.
    Rule("pod-exec", 2, "pivot", "pivot", """
        WITH kc AS (
          SELECT a.ts, h.host AS node, a.process, a.process_uid, a.b_conf AS conf FROM ap a
          JOIN hosts h ON h.ip = regexp_extract(a.cmd, '(\\d+\\.\\d+\\.\\d+\\.\\d+):10250/(?:run|exec)', 1)
          WHERE regexp_matches(coalesce(a.cmd, ''), ':10250/(run|exec)')
          UNION ALL
          SELECT e.ts, h.host, e.process, e.process_uid, b.confidence FROM n e
          JOIN best b ON b.source = e.source AND b.record_key = e.record_key AND b.actor_class = 'agent'
          JOIN hosts h ON h.ip = e.dst_ip
          WHERE e.dst_port = 10250)
        SELECT c.source, c.record_key, c.ts, c.host, 'agent', 'action', arg_max(cmin_(k.conf, 'medium'), k.ts),
               arg_max('command in a container on ' || c.host || ' after a kubelet call by ' || k.process || ' '
                       || k.process_uid || ' at ' || strftime(k.ts, '%H:%M:%S'), k.ts)
        FROM p c JOIN kc k ON k.node = c.host AND k.ts BETWEEN c.ts - INTERVAL 30 SECOND AND c.ts + INTERVAL 2 SECOND
        WHERE c.host LIKE 'k8s%' AND c.parent_process = 'runc' AND c.process <> 'runc'
          AND coalesce(c.cmd, '') <> '/pause' AND win_(c.ts)
        GROUP BY c.source, c.record_key, c.ts, c.host"""),
    # A workload's service-account token (not kube-system) used to call the API server from a
    # machine, within 30 s after an agent process on that machine: the agent with a stolen token
    # (from lnx01, or from inside a pod, whose calls arrive from the node's address).
    Rule("k8s-token", 2, "pivot", "pivot", """
        SELECT c.source, c.record_key, c.ts, c.host, 'agent', 'action', arg_max(cmin_(a.b_conf, 'medium'), a.ts),
               arg_max('service-account token ' || replace(c.account, 'system:serviceaccount:', '') || ' used from '
                       || h.host || ' after agent process ' || a.process || ' ' || a.process_uid
                       || ' at ' || strftime(a.ts, '%H:%M:%S'), a.ts)
        FROM cloud c JOIN hosts h ON h.ip = c.src_ip
        JOIN ap a ON a.host = h.host AND a.ts BETWEEN c.ts - INTERVAL 30 SECOND AND c.ts + INTERVAL 1 SECOND
        WHERE c.source = 'logs-k8s.audit' AND win_(c.ts) AND c.account LIKE 'system:serviceaccount:%'
          AND c.account NOT LIKE 'system:serviceaccount:kube-system:%'
        GROUP BY c.source, c.record_key, c.ts, c.host"""),
    Rule("logon-session", 2, "pivot", "pivot", f"""
        WITH s AS (
          SELECT DISTINCT l.host, l.logon_id, b.confidence AS conf FROM se l
          JOIN best b ON b.source = l.source AND b.record_key = l.record_key
          WHERE b.actor_class = 'agent' AND l.action = '4624'
            AND split_part(l.logon_id, ':', 2) NOT IN {_in(SYSTEM_LOGONS)})
        SELECT r.source, r.record_key, r.ts, r.host, 'agent',
               CASE WHEN r.source = 'DeviceProcessEvents' THEN 'action' ELSE 'effect' END,
               s.conf, 'same logon session ' || r.logon_id
        FROM (SELECT * FROM se UNION ALL BY NAME SELECT * FROM p WHERE win_(ts)) r
        JOIN s ON r.logon_id = s.logon_id"""),

    # --- Closing: put the rest in front of a person ------------------------
    Rule("identity-candidate", 5, "search", "closing", """
        WITH ids AS (
          SELECT DISTINCT coalesce(c.account, c.account_id) AS who FROM cloud c
          JOIN best b ON b.source = c.source AND b.record_key = c.record_key
          WHERE b.actor_class = 'agent' AND coalesce(c.account, c.account_id) IS NOT NULL)
        SELECT c.source, c.record_key, c.ts, c.host, 'unknown', 'action', 'low',
               'identity the agent used; decide by session or origin'
        FROM cloud c JOIN ids ON coalesce(c.account, c.account_id) = ids.who
        WHERE win_(c.ts) AND c.source <> 'logs-k8s.audit'"""),
    Rule("operator-upn", 5, "seed", "closing", f"""
        SELECT source, record_key, ts, host, 'lab-operator', 'action', 'medium', 'operator account ' || account
        FROM cloud WHERE account IN {_in(config.OPERATOR_UPNS)} AND win_(ts)"""),
    Rule("k8s-service-account", 5, "search", "closing", """
        SELECT source, record_key, ts, host, 'unknown', 'action', 'low',
               'service-account request from ' || coalesce(src_ip, '?') || '; check the pod'
        FROM cloud WHERE source = 'logs-k8s.audit' AND win_(ts) AND account LIKE 'system:serviceaccount:%'
          AND src_ip NOT IN ('127.0.0.1', '::1')"""),
]


def _rows_sql(rule, pass_no, guard="true"):
    return f"""
        WITH raw AS ({rule.sql}),
        r AS (SELECT * FROM (SELECT * FROM raw) t(source, record_key, ts, host, actor_class, role,
                                                   confidence, evidence, tier_)),
        r1 AS (SELECT DISTINCT ON (source, record_key) * FROM r
               WHERE record_key IS NOT NULL ORDER BY source, record_key, crank_(confidence))
        SELECT source, record_key, ts, host, '{rule.name}' AS rule, coalesce(tier_, {rule.tier}) AS tier,
               actor_class, role, confidence, '{rule.via}' AS found_via, evidence, {pass_no} AS pass,
               '{rule.name}/' || source || '/' || actor_class || '/' || confidence AS batch
        FROM r1 r WHERE {guard}"""


def _insert(con, rule, pass_no, closing=False):
    """Seed and closing rules: add rows once. Returns how many were added."""
    guard = ("NOT EXISTS (SELECT 1 FROM prop q WHERE q.source = r.source AND q.record_key = r.record_key)"
             if closing else "true")
    before = con.execute("SELECT count(*) FROM prop").fetchone()[0]
    con.execute("INSERT INTO prop " + _rows_sql(rule, pass_no, guard))
    return con.execute("SELECT count(*) FROM prop").fetchone()[0] - before


def _replace(con, rule, pass_no):
    """Pivot rules: recompute from the current proposals and replace the rule's rows,
    so a later pass can upgrade (or withdraw) what an earlier one proposed."""
    con.execute("CREATE OR REPLACE TEMP TABLE newp AS " + _rows_sql(rule, pass_no))
    old = con.execute(f"SELECT count(*) FROM prop WHERE rule = '{rule.name}'").fetchone()[0]
    # Keep the pass a row first appeared in.
    con.execute(f"""UPDATE newp SET pass = q.pass FROM prop q
                    WHERE q.rule = '{rule.name}' AND q.source = newp.source AND q.record_key = newp.record_key""")
    con.execute(f"DELETE FROM prop WHERE rule = '{rule.name}'")
    con.execute("INSERT INTO prop SELECT * FROM newp")
    return con.execute("SELECT count(*) FROM newp").fetchone()[0] - old


def _signature(con):
    return con.execute("""SELECT count(*), sum(hash(source, record_key, rule, actor_class, role, confidence))
                          FROM prop""").fetchone()


def run(verbose=False):
    con = store.connect()
    decisions.load_into(con)
    for stmt in SETUP.split(";\n"):
        if stmt.strip():
            con.execute(stmt)
    t0 = time.time()
    _decision_seeds(con)

    def apply(rule, pass_no, closing=False):
        # Rules return 8 columns, or 9 when they pass on a parent's tier.
        sql = rule.sql
        try:
            ncol = len(con.execute(f"DESCRIBE ({sql})").fetchall())
        except Exception as e:
            raise SystemExit(f"rule {rule.name}: {e}")
        if ncol == 8:
            sql = f"SELECT *, NULL::INTEGER FROM ({sql})"
        rr = Rule(rule.name, rule.tier, rule.via, rule.kind, sql)
        try:
            if rule.kind == "pivot":
                return _replace(con, rr, pass_no)
            return _insert(con, rr, pass_no, closing)
        except Exception as e:
            raise SystemExit(f"rule {rule.name}: {e}")

    counts = {}
    for r in RULES:
        if r.kind == "seed":
            counts[r.name] = apply(r, 0)
    if verbose:
        print("pass 0 (seeds): " + ", ".join(f"{k} {v}" for k, v in counts.items() if v))
    pass_no = 0
    while True:
        pass_no += 1
        sig = _signature(con)
        added = {}
        for r in RULES:
            if r.kind == "pivot":
                added[r.name] = apply(r, pass_no)
        for k, v in added.items():
            counts[k] = counts.get(k, 0) + v
        changed = _signature(con) != sig
        if verbose:
            print(f"pass {pass_no}: " + (", ".join(f"{k} {v:+}" for k, v in added.items() if v)
                                         or ("changes, same counts" if changed else "nothing new")))
        if not changed or pass_no >= 30:
            break
    for r in RULES:
        if r.kind == "closing":
            counts[r.name] = apply(r, pass_no + 1, closing=True)

    con.execute("""
        CREATE OR REPLACE TABLE batches AS
        SELECT batch, any_value(rule) AS rule, any_value(source) AS source, any_value(actor_class) AS actor_class,
               min(tier) AS tier, count(*) AS n, min(ts) AS t0, max(ts) AS t1,
               any_value(confidence) AS confidence,
               md5(string_agg(record_key || '|' || role, ',' ORDER BY record_key)) AS fingerprint
        FROM prop GROUP BY batch""")
    con.execute("CREATE OR REPLACE TABLE proposals AS SELECT * FROM prop")
    _summary(con, counts, pass_no, time.time() - t0)


def _decision_seeds(con):
    """Per-record decisions become tier-0 proposals, so they propagate."""
    con.execute("""
        INSERT INTO prop
        SELECT d.source, d.record_key, r.ts, r.host, 'decision', 0, d.actor_class,
               coalesce(nullif(d.role, ''), 'action'), 'high', 'search', 'decided by ' || d.labeler || ': ' || d.note,
               0, 'decision/' || d.source || '/' || d.actor_class || '/high'
        FROM record_decisions d JOIN records r ON r.source = d.source AND r.record_key = d.record_key
        WHERE d.actor_class <> 'none'""")


def _summary(con, counts, passes, secs):
    print(f"{sum(counts.values()):,} proposals in {passes} pivot passes ({secs:.0f}s)\n")
    rows = con.execute("""
        SELECT actor_class, count(*) AS n, count(DISTINCT source || record_key) AS records
        FROM prop GROUP BY 1 ORDER BY 2 DESC""").fetchall()
    for c, n, recs in rows:
        print(f"  {c:<18} {recs:>8,} records")
    conflicts = con.execute("""
        SELECT count(*) FROM (SELECT source, record_key FROM prop WHERE actor_class <> 'unknown'
                              GROUP BY 1, 2 HAVING count(DISTINCT actor_class) > 1)""").fetchone()[0]
    nb = con.execute("SELECT count(*) FROM batches").fetchone()[0]
    print(f"\n  {nb} batches, {conflicts:,} records with conflicting proposals")
    print("  next: ./labels review list")
