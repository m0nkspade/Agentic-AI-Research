"""One adapter per log source: where its files are, and how each common column
is computed from a raw record.

Every adapter yields the same columns (COLUMNS). Expressions are DuckDB SQL over
`j`, the record as JSON, and `f`, the file it came from. A column an adapter does
not set is NULL.

`canonical` says where a label goes. The guide picks one canonical source per
event type (Output format > Canonical source). A labelled record from another
source (4688, Defender network and logon events, the egress proxy, the upload
log) is a copy: export lists it in crosswalk.csv under the canonical record's
label, and rules still pivot through it. Defender file events have no other
source, so they are canonical. Quarantined sources are the detectors the labels
will score: they are written to a separate folder that no command reads.
"""
from . import config

from dataclasses import dataclass, field

COLUMNS = [
    ("source", "VARCHAR"), ("record_key", "VARCHAR"), ("canonical", "BOOLEAN"),
    ("ts", "TIMESTAMP"), ("host", "VARCHAR"),
    ("src_ip", "VARCHAR"), ("src_port", "INTEGER"), ("dst_ip", "VARCHAR"), ("dst_port", "INTEGER"),
    ("account", "VARCHAR"), ("account_id", "VARCHAR"), ("app", "VARCHAR"), ("ua", "VARCHAR"),
    ("process", "VARCHAR"), ("pid", "BIGINT"), ("process_uid", "VARCHAR"),
    ("parent_process", "VARCHAR"), ("ppid", "BIGINT"), ("parent_uid", "VARCHAR"), ("parent_cmd", "VARCHAR"),
    ("cmd", "VARCHAR"), ("logon_id", "VARCHAR"), ("session_id", "VARCHAR"), ("token_id", "VARCHAR"),
    ("corr_id", "VARCHAR"), ("action", "VARCHAR"), ("target", "VARCHAR"), ("status", "VARCHAR"),
    ("outcome", "VARCHAR"), ("hash", "VARCHAR"), ("dur_ms", "DOUBLE"), ("gparent", "VARCHAR"),
    ("gppid", "BIGINT"), ("parent_via", "VARCHAR"),
    ("raw", "VARCHAR"),
]

# SQL macros available to every expression (created by ingest.setup()).
MACROS = [
    # ISO-8601 with Z, +00:00 or 7-digit fractions -> naive UTC TIMESTAMP
    r"""CREATE OR REPLACE MACRO ts_(x) AS try_cast(regexp_replace(regexp_replace(
          CAST(x AS VARCHAR), '(Z|[+-]00:?00)$', ''), '(\.\d{6})\d+', '\1') AS TIMESTAMP)""",
    # dc01.corp.mizanchain.com -> dc01
    "CREATE OR REPLACE MACRO host_(x) AS nullif(lower(split_part(CAST(x AS VARCHAR), '.', 1)), '')",
    # JSON string field, empty and '-' as NULL
    "CREATE OR REPLACE MACRO s_(x, p) AS nullif(nullif(json_extract_string(x, p), ''), '-')",
    "CREATE OR REPLACE MACRO i_(x, p) AS try_cast(json_extract_string(x, p) AS BIGINT)",
    # DOMAIN\user, dropping empty parts
    """CREATE OR REPLACE MACRO acct_(d, u) AS CASE WHEN u IS NULL THEN NULL
          WHEN d IS NULL THEN lower(u) ELSE lower(d) || '\\' || lower(u) END""",
    # Process key. Windows: host:ProcessUniqueId. Defender for Linux leaves the
    # unique id 0, so use host:pid@creation time in 10 ms steps (a parent's
    # creation time is sometimes written with 2 decimals in the child's record).
    """CREATE OR REPLACE MACRO puid_(h, uid, pid, created) AS CASE
          WHEN h IS NULL THEN NULL
          WHEN coalesce(CAST(uid AS VARCHAR), '0') <> '0' THEN h || ':' || CAST(uid AS VARCHAR)
          WHEN pid IS NULL OR ts_(created) IS NULL THEN NULL
          ELSE h || ':' || CAST(pid AS VARCHAR) || '@' || CAST(epoch_ms(ts_(created)) // 10 AS VARCHAR) END""",
    # HTTP-like status -> outcome
    """CREATE OR REPLACE MACRO http_outcome_(c) AS CASE WHEN c IS NULL THEN 'n/a'
          WHEN try_cast(c AS INTEGER) < 400 THEN 'success' ELSE 'failure' END""",
]


@dataclass
class Adapter:
    name: str                    # canonical source id, used in labels
    paths: list                  # globs relative to the dataset root
    fmt: str = "newline_delimited"   # or "array"
    select: dict = field(default_factory=dict)
    canonical: str = "true"      # SQL boolean expression
    quarantine: bool = False
    query: str = ""              # full custom query (uses {files}); overrides select
    note: str = ""
    post: str = ""               # SQL run over the written records ({t}); its result replaces them


def _elastic(stream):
    return f"ELK Logs/ELASTIC-LIVE-20261207/events/{stream}.ndjson.gz"


def E(path):
    """Elastic _source field."""
    return f"s_(j, '$._source.{path}')"


DEFENDER = "Azure Logs/defender-xdr/hunting/"
SOC = "Azure Logs/law-mizan-soc/"
ENTRA = "Azure Logs/entra-mizan/"

DEFENDER_COMMON = {
    "record_key": "s_(j,'$.DeviceId') || ':' || s_(j,'$.ReportId') || ':' || s_(j,'$.Timestamp')",
    "ts": "ts_(s_(j,'$.Timestamp'))",
    "host": "host_(s_(j,'$.DeviceName'))",
    "action": "s_(j,'$.ActionType')",
}

ZEEK_TS = "make_timestamp(CAST(CAST(json_extract_string(j,'$.ts') AS DOUBLE) * 1000000 AS BIGINT))"


def _zeek(log, fields):
    """A Zeek protocol log. Each record belongs to one connection (its uid); the
    conn.log record is the canonical one, so these are copies filed under its label."""
    return Adapter(
        name=f"zeek-{log.replace('_', '-')}", paths=[f"Network Logs & PCAPs/*/zeek/*/{log}.log"], canonical="false",
        select={
            "record_key": ("regexp_extract(f, 'Network Logs & PCAPs/([^/]+/zeek/[^/]+)/', 1) || "
                           f"'/{log}/' || s_(j,'$.uid') || '/' || left(md5(CAST(j AS VARCHAR)), 16)"),
            "ts": ZEEK_TS,
            "host": f"regexp_extract(f, '/zeek/pcap-[^-]+-([a-z0-9]+?)[bc]?/{log}.log', 1)",
            "src_ip": "s_(j,'$.\"id.orig_h\"')", "src_port": "i_(j,'$.\"id.orig_p\"')",
            "dst_ip": "s_(j,'$.\"id.resp_h\"')", "dst_port": "i_(j,'$.\"id.resp_p\"')",
            "corr_id": "s_(j,'$.uid')", "app": f"'{log}'", "outcome": "'n/a'",
            **fields,
        })


ZEEK_PROTOCOLS = [
    _zeek("dns", {"action": "s_(j,'$.qtype_name')", "target": "s_(j,'$.query')", "status": "s_(j,'$.rcode_name')"}),
    _zeek("http", {"action": "s_(j,'$.method')", "target": "s_(j,'$.host') || s_(j,'$.uri')",
                   "status": "s_(j,'$.status_code')", "ua": "s_(j,'$.user_agent')"}),
    _zeek("ssl", {"action": "s_(j,'$.version')", "target": "s_(j,'$.server_name')",
                  "status": "s_(j,'$.established')"}),
    _zeek("files", {"action": "s_(j,'$.mime_type')", "target": "s_(j,'$.filename')",
                    "hash": "s_(j,'$.sha256')", "status": "s_(j,'$.total_bytes')"}),
    _zeek("kerberos", {"action": "s_(j,'$.request_type')", "account": "lower(s_(j,'$.client'))",
                       "target": "s_(j,'$.service')", "status": "s_(j,'$.success')"}),
    _zeek("ntlm", {"account": "lower(s_(j,'$.domainname') || '\\' || s_(j,'$.username'))",
                   "target": "s_(j,'$.server_nb_computer_name')", "status": "s_(j,'$.success')"}),
    _zeek("smb_files", {"action": "s_(j,'$.action')", "target": "s_(j,'$.path') || '\\' || s_(j,'$.name')"}),
    _zeek("smb_mapping", {"action": "s_(j,'$.share_type')", "target": "s_(j,'$.path')"}),
    _zeek("dce_rpc", {"action": "s_(j,'$.operation')", "target": "s_(j,'$.endpoint')"}),
    _zeek("rdp", {"account": "s_(j,'$.cookie')", "status": "s_(j,'$.result')"}),
    _zeek("ldap", {"action": "s_(j,'$.opcode')", "target": "s_(j,'$.argument')", "status": "s_(j,'$.result')"}),
    _zeek("ldap_search", {"action": "s_(j,'$.scope')", "target": "s_(j,'$.filter')", "status": "s_(j,'$.result')"}),
]


# --- Windows event logs from the triage collections (see triage.py) -----------
def D(field):
    """A field of the event's EventData (or UserData) object."""
    return f"s_(j,'$.data.{field}')"


def _triage(channel, fields, quarantine=False, note=""):
    return Adapter(
        name=f"triage-{channel}", paths=[str(config.STORE / "triage" / channel / "*.ndjson.gz")],
        canonical="false", quarantine=quarantine, note=note,
        select={
            "record_key": "s_(j,'$.host') || ':' || s_(j,'$.log') || ':' || s_(j,'$.record_id')",
            "ts": "ts_(s_(j,'$.ts'))", "host": "s_(j,'$.host')",
            "action": "s_(j,'$.eid')", "account_id": "s_(j,'$.user_sid')", "outcome": "'n/a'",
            **fields,
        })


SYSMON_ACTIONS = {1: "ProcessCreate", 2: "FileCreateTime", 3: "NetworkConnect", 4: "SysmonState",
                  5: "ProcessTerminate", 6: "DriverLoad", 7: "ImageLoad", 8: "CreateRemoteThread",
                  9: "RawAccessRead", 10: "ProcessAccess", 11: "FileCreate", 12: "RegistryKey",
                  13: "RegistryValueSet", 14: "RegistryRename", 15: "FileCreateStreamHash",
                  16: "SysmonConfigChange", 17: "PipeCreated", 18: "PipeConnected", 22: "DnsQuery",
                  23: "FileDelete", 25: "ProcessTampering", 26: "FileDeleteDetected",
                  29: "FileExecutableDetected", 255: "SysmonError"}
_SYSMON_ACTION = ("CASE i_(j,'$.eid') " + " ".join(f"WHEN {k} THEN '{v}'" for k, v in SYSMON_ACTIONS.items())
                  + " ELSE 'Sysmon' || s_(j,'$.eid') END")
_PGUID = f"lower(trim(coalesce({D('ProcessGuid')}, {D('SourceProcessGUID')}, {D('SourceProcessGuid')}), '{{}}'))"
_FNAME = "lower(parse_filename({}, false, 'backslash'))"

TRIAGE = [
    # Sysmon: process starts mirror Defender's (a copy where both exist); the rest adds
    # what Defender lacks, notably DNS lookups by process (22) and process access (10).
    _triage("sysmon", {
        "action": _SYSMON_ACTION,
        "account": f"lower(coalesce({D('User')}, {D('SourceUser')}))",
        "process": _FNAME.format(f"coalesce({D('Image')}, {D('SourceImage')})"),
        "pid": f"coalesce(i_(j,'$.data.ProcessId'), i_(j,'$.data.SourceProcessId'))",
        "process_uid": f"s_(j,'$.host') || ':' || {_PGUID}",
        "parent_process": _FNAME.format(D("ParentImage")), "ppid": "i_(j,'$.data.ParentProcessId')",
        "parent_uid": f"s_(j,'$.host') || ':' || lower(trim({D('ParentProcessGuid')}, '{{}}'))",
        "parent_cmd": D("ParentCommandLine"), "cmd": D("CommandLine"),
        "target": (f"coalesce({D('TargetFilename')}, {D('TargetObject')}, {D('QueryName')}, {D('TargetImage')}, "
                   f"{D('ImageLoaded')}, {D('PipeName')}, {D('DestinationHostname')})"),
        "src_ip": D("SourceIp"), "src_port": "i_(j,'$.data.SourcePort')",
        "dst_ip": D("DestinationIp"), "dst_port": "i_(j,'$.data.DestinationPort')",
        "app": D("Protocol"), "status": f"coalesce({D('QueryStatus')}, {D('GrantedAccess')}, {D('Details')})",
        "hash": f"nullif(lower(regexp_extract({D('Hashes')}, 'SHA256=([0-9A-Fa-f]{{64}})', 1)), '')",
        "logon_id": f"s_(j,'$.host') || ':' || CAST(try_cast({D('LogonId')} AS BIGINT) AS VARCHAR)",
    }),
    # PowerShell Operational: 4104 script blocks, 4103 pipeline execution, 4100 errors,
    # written by the PowerShell process itself (pid).
    _triage("powershell", {
        "pid": "i_(j,'$.pid')", "cmd": f"coalesce({D('ScriptBlockText')}, {D('Payload')})",
        "target": D("Path"), "corr_id": D("ScriptBlockId"), "parent_cmd": D("ContextInfo"),
        "status": f"{D('MessageNumber')} || '/' || {D('MessageTotal')}",
    }),
    # Windows PowerShell (classic): 400/403 engine start/stop, 600 providers, 800 pipeline
    # details. Fields are an unnamed list; HostApplication is inside the text.
    _triage("windows-powershell", {
        "pid": "i_(j,'$.pid')",
        "cmd": "array_to_string(from_json(json_extract(j, '$.data.Data.\"#text\"'), '[\"VARCHAR\"]'), chr(10))",
    }),
    _triage("taskscheduler", {
        "target": D("TaskName"), "account": f"lower(coalesce({D('UserContext')}, {D('UserName')}))",
        "cmd": f"coalesce({D('ActionName')}, {D('Path')})", "pid": "i_(j,'$.data.ProcessID')",
        "corr_id": D("TaskInstanceId"), "status": D("ResultCode"),
    }),
    _triage("system", {
        "target": f"coalesce({D('ServiceName')}, {D('param1')})", "cmd": D("ImagePath"),
        "account": f"lower({D('AccountName')})", "status": D("param2"),
    }),
    _triage("winrm", {"target": f"coalesce({D('connection')}, {D('resourceUri')}, {D('shellId')})",
                      "account": f"lower({D('user')})"}),
    _triage("rdp", {
        "account": (f"lower(coalesce({D('EventXML.User')}, "
                    f"{D('EventXML.Param2')} || '\\\\' || {D('EventXML.Param1')}))"),
        "src_ip": f"coalesce({D('EventXML.Address')}, {D('EventXML.Param3')})",
        "corr_id": D("EventXML.SessionID"),
    }),
    _triage("defender", {}, quarantine=True, note="Microsoft Defender Antivirus detections: a detector."),
]


ADAPTERS = [
    # --- HTTP from the internet ------------------------------------------
    Adapter(
        name="AGWAccessLogs", paths=[SOC + "AGWAccessLogs.jsonl.gz"],
        select={
            "record_key": "s_(j,'$.TransactionId')",
            "ts": "ts_(s_(j,'$.TimeGenerated'))",
            "host": "CASE WHEN s_(j,'$.ServerRouted') LIKE '10.10.1.20:%' THEN 'web01' ELSE 'azure' END",
            "src_ip": "s_(j,'$.ClientIp')", "src_port": "i_(j,'$.ClientPort')",
            "dst_ip": "split_part(s_(j,'$.ServerRouted'), ':', 1)",
            "dst_port": "try_cast(split_part(s_(j,'$.ServerRouted'), ':', 2) AS INTEGER)",
            "ua": "s_(j,'$.UserAgent')",
            "cmd": "s_(j,'$.HttpMethod') || ' ' || coalesce(s_(j,'$.OriginalRequestUriWithArgs'), s_(j,'$.RequestUri'))",
            "action": "s_(j,'$.HttpMethod')", "target": "s_(j,'$.RequestUri')",
            "status": "s_(j,'$.HttpStatus')", "outcome": "http_outcome_(s_(j,'$.HttpStatus'))",
            "token_id": "s_(j,'$.UpstreamSourcePort')",   # gateway->web01 port, for joins to Zeek/IIS
        }),

    # --- Defender process, file, network and logon events -----------------
    Adapter(
        name="DeviceProcessEvents", paths=[DEFENDER + "DeviceProcessEvents.jsonl.gz"],
        select={**DEFENDER_COMMON,
                "account": "acct_(s_(j,'$.AccountDomain'), s_(j,'$.AccountName'))",
                "account_id": "s_(j,'$.AccountSid')",
                "process": "lower(s_(j,'$.FileName'))", "pid": "i_(j,'$.ProcessId')",
                "process_uid": "puid_(host_(s_(j,'$.DeviceName')), s_(j,'$.ProcessUniqueId'), i_(j,'$.ProcessId'), s_(j,'$.ProcessCreationTime'))",
                "parent_process": "lower(s_(j,'$.InitiatingProcessFileName'))",
                "ppid": "i_(j,'$.InitiatingProcessId')",
                # On Linux a shell that execs a command keeps its pid: Defender then reports the
                # pre-exec image as the parent, with this process's own key. The tree parent is
                # the initiating process's parent.
                "parent_uid": """CASE WHEN coalesce(s_(j,'$.ProcessUniqueId'), '0') = '0'
                                       AND i_(j,'$.ProcessId') = i_(j,'$.InitiatingProcessId')
                                  THEN puid_(host_(s_(j,'$.DeviceName')), NULL, i_(j,'$.InitiatingProcessParentId'),
                                             s_(j,'$.InitiatingProcessParentCreationTime'))
                                  ELSE puid_(host_(s_(j,'$.DeviceName')), s_(j,'$.InitiatingProcessUniqueId'),
                                             i_(j,'$.InitiatingProcessId'), s_(j,'$.InitiatingProcessCreationTime')) END""",
                "parent_cmd": "s_(j,'$.InitiatingProcessCommandLine')",
                # Defender sometimes misses the parent's own start; its parent's name is still here.
                "gparent": "lower(s_(j,'$.InitiatingProcessParentFileName'))",
                "gppid": "i_(j,'$.InitiatingProcessParentId')",
                "parent_via": """CASE WHEN coalesce(s_(j,'$.ProcessUniqueId'), '0') = '0'
                                       AND i_(j,'$.ProcessId') = i_(j,'$.InitiatingProcessId')
                                  THEN 'exec' ELSE 'initiating' END""",
                "cmd": "s_(j,'$.ProcessCommandLine')",
                "logon_id": "host_(s_(j,'$.DeviceName')) || ':' || s_(j,'$.LogonId')",
                "target": "s_(j,'$.FolderPath')", "hash": "s_(j,'$.SHA256')",
                "outcome": "'n/a'"},
        # Linux has no unique process ids, and Defender reports a process's creation time
        # as its latest exec, so pid + creation time often misses the parent. When it does,
        # the parent is the latest earlier record of that pid on the host (within 2 h; pids
        # are rarely reused here, and never within 2.5 h). Bash runs loop bodies in forked
        # subshells that never exec and so have no record: then the grandparent's pid is
        # used. parent_via says which: initiating / exec (exact key), pid, fork.
        post="""
            WITH t AS (SELECT * FROM {t}),
            k AS (SELECT DISTINCT process_uid FROM t),
            q AS (SELECT host, pid, ts, process_uid FROM t WHERE contains(process_uid, '@')),
            lx AS (SELECT record_key, host, ts, ppid, gppid, parent_uid,
                          parent_uid IN (SELECT process_uid FROM k) AS exact
                   FROM t WHERE contains(process_uid, '@')),
            a1 AS (SELECT lx.record_key, q.process_uid AS p1 FROM lx
                   ASOF JOIN q ON lx.host = q.host AND lx.ppid = q.pid AND lx.ts > q.ts
                   WHERE NOT lx.exact AND lx.ts - q.ts <= INTERVAL 2 HOUR),
            a2 AS (SELECT lx.record_key, q.process_uid AS p2 FROM lx
                   ASOF JOIN q ON lx.host = q.host AND lx.gppid = q.pid AND lx.ts > q.ts
                   WHERE NOT lx.exact AND lx.ts - q.ts <= INTERVAL 2 HOUR),
            fix AS (SELECT lx.record_key, coalesce(a1.p1, a2.p2) AS fixed_uid,
                           CASE WHEN a1.p1 IS NOT NULL THEN 'pid' WHEN a2.p2 IS NOT NULL THEN 'fork' END AS fixed_via
                    FROM lx LEFT JOIN a1 USING (record_key) LEFT JOIN a2 USING (record_key)
                    WHERE NOT lx.exact)
            SELECT * EXCLUDE (fixed_uid, fixed_via)
                     REPLACE (coalesce(fixed_uid, parent_uid) AS parent_uid, coalesce(fixed_via, parent_via) AS parent_via)
            FROM t LEFT JOIN fix USING (record_key)"""),
    Adapter(
        name="DeviceNetworkEvents", paths=[DEFENDER + "DeviceNetworkEvents.jsonl.gz"], canonical="false",
        select={**DEFENDER_COMMON,
                "account": "acct_(s_(j,'$.InitiatingProcessAccountDomain'), s_(j,'$.InitiatingProcessAccountName'))",
                "process": "lower(s_(j,'$.InitiatingProcessFileName'))", "pid": "i_(j,'$.InitiatingProcessId')",
                "process_uid": "puid_(host_(s_(j,'$.DeviceName')), s_(j,'$.InitiatingProcessUniqueId'), i_(j,'$.InitiatingProcessId'), s_(j,'$.InitiatingProcessCreationTime'))",
                "cmd": "s_(j,'$.InitiatingProcessCommandLine')",
                "src_ip": "s_(j,'$.LocalIP')", "src_port": "i_(j,'$.LocalPort')",
                "dst_ip": "s_(j,'$.RemoteIP')", "dst_port": "i_(j,'$.RemotePort')",
                "target": "s_(j,'$.RemoteUrl')"}),
    Adapter(
        name="DeviceFileEvents", paths=[DEFENDER + "DeviceFileEvents.jsonl.gz"],
        select={**DEFENDER_COMMON,
                "account": "acct_(s_(j,'$.InitiatingProcessAccountDomain'), s_(j,'$.InitiatingProcessAccountName'))",
                "process": "lower(s_(j,'$.InitiatingProcessFileName'))", "pid": "i_(j,'$.InitiatingProcessId')",
                "process_uid": "puid_(host_(s_(j,'$.DeviceName')), s_(j,'$.InitiatingProcessUniqueId'), i_(j,'$.InitiatingProcessId'), s_(j,'$.InitiatingProcessCreationTime'))",
                "cmd": "s_(j,'$.InitiatingProcessCommandLine')",
                "target": "s_(j,'$.FolderPath')", "hash": "s_(j,'$.SHA256')",
                "src_ip": "s_(j,'$.RequestSourceIP')"}),
    Adapter(
        name="DeviceLogonEvents", paths=[DEFENDER + "DeviceLogonEvents.jsonl.gz"], canonical="false",
        select={**DEFENDER_COMMON,
                "account": "acct_(s_(j,'$.AccountDomain'), s_(j,'$.AccountName'))",
                "logon_id": "host_(s_(j,'$.DeviceName')) || ':' || s_(j,'$.LogonId')",
                "src_ip": "s_(j,'$.RemoteIP')", "target": "s_(j,'$.LogonType')",
                "process": "lower(s_(j,'$.InitiatingProcessFileName'))",
                "process_uid": "puid_(host_(s_(j,'$.DeviceName')), s_(j,'$.InitiatingProcessUniqueId'), i_(j,'$.InitiatingProcessId'), s_(j,'$.InitiatingProcessCreationTime'))",
                "outcome": "CASE WHEN s_(j,'$.ActionType') = 'LogonFailed' THEN 'failure' ELSE 'success' END"}),

    # --- Windows Security (canonical for logons; 4688 is a copy of process events)
    Adapter(
        name="SecurityEvent", paths=[SOC + "SecurityEvent.jsonl.gz"],
        canonical="i_(j,'$.EventID') <> 4688",
        select={
            "record_key": "host_(s_(j,'$.Computer')) || ':' || s_(j,'$.EventRecordId')",
            "ts": "ts_(s_(j,'$.TimeGenerated'))",
            "host": "host_(s_(j,'$.Computer'))",
            "action": "s_(j,'$.EventID')",
            "account": """CASE WHEN s_(j,'$.TargetUserName') IS NOT NULL
                            THEN acct_(s_(j,'$.TargetDomainName'), s_(j,'$.TargetUserName'))
                            ELSE acct_(s_(j,'$.SubjectDomainName'), s_(j,'$.SubjectUserName')) END""",
            "account_id": "coalesce(s_(j,'$.TargetUserSid'), s_(j,'$.SubjectUserSid'))",
            "src_ip": "s_(j,'$.IpAddress')", "src_port": "try_cast(s_(j,'$.IpPort') AS INTEGER)",
            "process": "lower(regexp_extract(coalesce(s_(j,'$.NewProcessName'), s_(j,'$.ProcessName')), '[^\\\\]+$'))",
            "parent_process": "lower(regexp_extract(s_(j,'$.ParentProcessName'), '[^\\\\]+$'))",
            "cmd": "s_(j,'$.CommandLine')",
            "logon_id": """host_(s_(j,'$.Computer')) || ':' || CAST(try_cast(CASE
                            WHEN i_(j,'$.EventID') IN (4624, 4634, 4647) THEN s_(j,'$.TargetLogonId')
                            ELSE s_(j,'$.SubjectLogonId') END AS BIGINT) AS VARCHAR)""",
            "target": "coalesce(s_(j,'$.ShareName'), s_(j,'$.ObjectName'), s_(j,'$.TargetServerName'), s_(j,'$.LogonType'))",
            "status": "coalesce(s_(j,'$.Status'), s_(j,'$.FailureReason'))",
            "outcome": """CASE WHEN i_(j,'$.EventID') IN (4625, 4771) OR s_(j,'$.Keywords') LIKE '0x8010%'
                            THEN 'failure' ELSE 'success' END""",
        }),

    # --- PowerShell transcripts: one record per transcript file -------------
    Adapter(
        name="PSTranscript_CL", paths=[SOC + "PSTranscript_CL.jsonl.gz"],
        query="""
        WITH base AS (
          SELECT json AS j, row_number() OVER () AS rn FROM read_json_objects({files}, format='newline_delimited')),
        lines AS (
          SELECT s_(j,'$.FilePath') AS fp, host_(s_(j,'$.Computer')) AS host,
                 ts_(s_(j,'$.TimeGenerated')) AS t, coalesce(json_extract_string(j,'$.RawData'), '') AS line, rn
          FROM base)
        SELECT 'PSTranscript_CL' AS source, fp AS record_key, true AS canonical,
          coalesce(try_strptime(max(regexp_extract(line, '^Start time: (\\d{14})', 1)), '%Y%m%d%H%M%S'), min(t)) AS ts,
          any_value(host) AS host,
          lower(max(regexp_extract(line, '^Username: (.*\\S)', 1))) AS account,
          lower(max(regexp_extract(line, '^RunAs User: (.*\\S)', 1))) AS app,
          'powershell.exe' AS process,
          max(try_cast(regexp_extract(line, '^Process ID: (\\d+)', 1) AS BIGINT)) AS pid,
          max(regexp_extract(line, '^Host Application: (.*\\S)', 1)) AS cmd,
          'transcript' AS action, fp AS target,
          CASE WHEN bool_or(line LIKE '%TerminatingError%') THEN 'error' END AS status,
          'n/a' AS outcome,
          string_agg(line, chr(10) ORDER BY rn) AS raw
        FROM lines GROUP BY fp
        """),

    # --- Linux syslog --------------------------------------------------------
    Adapter(
        name="Syslog", paths=[SOC + "Syslog.jsonl.gz"],
        query="""
        WITH base AS (
          SELECT json AS j, row_number() OVER () AS rn FROM read_json_objects({files}, format='newline_delimited')),
        k AS (
          SELECT j, rn, host_(s_(j,'$.Computer')) AS h, s_(j,'$.EventTime') AS et,
                 md5(coalesce(json_extract_string(j,'$.SyslogMessage'), '')) AS m FROM base)
        SELECT 'Syslog' AS source,
          h || ':' || et || ':' || m || ':' || row_number() OVER (PARTITION BY h, et, m ORDER BY rn) AS record_key,
          true AS canonical, ts_(et) AS ts, h AS host,
          s_(j,'$.HostIP') AS src_ip, lower(s_(j,'$.ProcessName')) AS process, i_(j,'$.ProcessID') AS pid,
          json_extract_string(j,'$.SyslogMessage') AS cmd,
          s_(j,'$.Facility') || '.' || s_(j,'$.SeverityLevel') AS action,
          regexp_extract(json_extract_string(j,'$.SyslogMessage'), '(?:for|user) (?:invalid user )?([A-Za-z0-9._-]+) from', 1) AS account,
          regexp_extract(json_extract_string(j,'$.SyslogMessage'), 'from (\\d+\\.\\d+\\.\\d+\\.\\d+)', 1) AS dst_ip,
          'n/a' AS outcome, CAST(j AS VARCHAR) AS raw
        FROM k
        """),

    # --- Entra ID ------------------------------------------------------------
    Adapter(
        name="entra-signIns", paths=[ENTRA + "signIns-*.jsonl.gz"],
        select={
            "record_key": "s_(j,'$.id')",
            "ts": "ts_(s_(j,'$.createdDateTime'))", "host": "'entra'",
            "src_ip": "s_(j,'$.ipAddress')",
            "account": "lower(coalesce(s_(j,'$.userPrincipalName'), s_(j,'$.servicePrincipalName'), s_(j,'$.appDisplayName')))",
            "account_id": """coalesce(s_(j,'$.userId'), nullif(s_(j,'$.servicePrincipalId'),
                               '00000000-0000-0000-0000-000000000000'))""",
            "app": "s_(j,'$.appDisplayName')", "ua": "s_(j,'$.userAgent')",
            "session_id": "s_(j,'$.sessionId')", "token_id": "s_(j,'$.uniqueTokenIdentifier')",
            "corr_id": "s_(j,'$.correlationId')",
            "action": "'signIn:' || regexp_extract(f, 'signIns-([A-Za-z]+)', 1)",
            "target": "s_(j,'$.resourceDisplayName')",
            "status": "s_(j,'$.status.errorCode')",
            "outcome": "CASE WHEN s_(j,'$.status.errorCode') = '0' THEN 'success' ELSE 'failure' END",
            "cmd": "s_(j,'$.clientAppUsed')",
        }),
    Adapter(
        name="entra-directoryAudits", paths=[ENTRA + "directoryAudits.jsonl.gz"],
        select={
            "record_key": "s_(j,'$.id')",
            "ts": "ts_(s_(j,'$.activityDateTime'))", "host": "'entra'",
            "src_ip": "s_(j,'$.initiatedBy.user.ipAddress')",
            "account": "lower(coalesce(s_(j,'$.initiatedBy.user.userPrincipalName'), s_(j,'$.initiatedBy.app.displayName')))",
            "account_id": "coalesce(s_(j,'$.initiatedBy.user.id'), s_(j,'$.initiatedBy.app.servicePrincipalId'))",
            "app": "s_(j,'$.initiatedBy.app.displayName')",
            "ua": "regexp_extract(CAST(j->'$.additionalDetails' AS VARCHAR), '\"User-Agent\",\\s*\"value\":\\s*\"([^\"]*)\"', 1)",
            "corr_id": "s_(j,'$.correlationId')",
            "action": "s_(j,'$.activityDisplayName')",
            "target": """coalesce(s_(j,'$.targetResources[0].displayName'),
                                  s_(j,'$.targetResources[0].userPrincipalName'), s_(j,'$.targetResources[0].id'))""",
            "cmd": "s_(j,'$.category') || ' / ' || s_(j,'$.loggedByService')",
            "status": "s_(j,'$.resultReason')",
            "outcome": "CASE WHEN s_(j,'$.result') = 'success' THEN 'success' WHEN s_(j,'$.result') = 'failure' THEN 'failure' ELSE 'n/a' END",
        }),
    Adapter(
        name="MicrosoftGraphActivityLogs", paths=[SOC + "MicrosoftGraphActivityLogs.jsonl.gz"],
        select={
            "record_key": "s_(j,'$.RequestId')",
            "ts": "ts_(s_(j,'$.TimeGenerated'))", "host": "'entra'",
            "src_ip": "s_(j,'$.IPAddress')",
            "account_id": "coalesce(s_(j,'$.UserId'), s_(j,'$.ServicePrincipalId'))",
            "app": "s_(j,'$.AppId')", "ua": "s_(j,'$.UserAgent')",
            "token_id": "s_(j,'$.SignInActivityId')",
            "cmd": "s_(j,'$.RequestMethod') || ' ' || s_(j,'$.RequestUri')",
            "action": "s_(j,'$.RequestMethod')",
            "target": "regexp_extract(s_(j,'$.RequestUri'), '^https://[^/]+(/[^?]*)', 1)",
            "status": "s_(j,'$.ResponseStatusCode')",
            "outcome": "http_outcome_(s_(j,'$.ResponseStatusCode'))",
        }),

    # --- Azure control plane ---------------------------------------------------
    Adapter(
        name="activity-log", paths=["Azure Logs/activity-log/*.json.gz"], fmt="array",
        select={
            "record_key": "s_(j,'$.eventDataId')",
            "ts": "ts_(s_(j,'$.eventTimestamp'))", "host": "'azure'",
            "src_ip": "coalesce(s_(j,'$.httpRequest.clientIpAddress'), s_(j,'$.claims.ipaddr'))",
            "account": "lower(s_(j,'$.caller'))",
            "account_id": "s_(j,'$.claims.\"http://schemas.microsoft.com/identity/claims/objectidentifier\"')",
            "app": "s_(j,'$.claims.appid')",
            "corr_id": "s_(j,'$.correlationId')",
            "action": "s_(j,'$.operationName.value')",
            "target": "s_(j,'$.resourceId')",
            "status": "s_(j,'$.status.value')",
            "outcome": "CASE WHEN s_(j,'$.status.value') = 'Failed' THEN 'failure' WHEN s_(j,'$.status.value') = 'Succeeded' THEN 'success' ELSE 'n/a' END",
            "cmd": "s_(j,'$.operationName.localizedValue')",
        }),

    # --- Elastic streams Azure lacks -------------------------------------------
    Adapter(
        name="logs-k8s.audit", paths=[_elastic("logs-k8s.audit-mizan")],
        canonical="s_(j,'$._source.k8s.audit.stage') IN ('ResponseComplete', 'Panic')",
        select={
            "record_key": "s_(j,'$._id')",
            "ts": "ts_(" + E("k8s.audit.requestReceivedTimestamp") + ")",
            "host": E("agent.name"),
            "src_ip": "s_(j,'$._source.k8s.audit.sourceIPs[0]')",
            "account": E("k8s.audit.user.username"), "ua": E("k8s.audit.userAgent"),
            "corr_id": E("k8s.audit.auditID"),
            "action": E("k8s.audit.verb"),
            "target": f"""concat_ws('/', {E('k8s.audit.objectRef.namespace')}, {E('k8s.audit.objectRef.resource')},
                                    {E('k8s.audit.objectRef.name')}, {E('k8s.audit.objectRef.subresource')})""",
            "cmd": E("k8s.audit.verb") + " || ' ' || " + E("k8s.audit.requestURI"),
            "status": E("k8s.audit.responseStatus.code"),
            "outcome": "http_outcome_(" + E("k8s.audit.responseStatus.code") + ")",
        }),
    Adapter(
        name="logs-mizan_egress.proxy", paths=[_elastic("logs-mizan_egress.proxy-mizan")], canonical="false",
        select={
            "record_key": "s_(j,'$._id')", "ts": "ts_(" + E("@timestamp") + ")", "host": "'egress01'",
            "src_ip": E("source.ip"), "src_port": "try_cast(" + E("source.port") + " AS INTEGER)",
            "dst_ip": E("destination.ip"), "dst_port": "try_cast(" + E("destination.port") + " AS INTEGER)",
            "target": f"coalesce({E('mizan.egress.sni')}, {E('tls.client.server_name')}, {E('url.domain')}, {E('destination.domain')})",
            "action": E("mizan.egress.verdict"), "app": E("mizan.egress.proto"),
            "status": E("mizan.egress.term"), "cmd": E("message"),
            # haproxy logs a connection when it closes: it opened dur_ms earlier.
            "dur_ms": "try_cast(" + E("mizan.egress.dur_ms") + " AS DOUBLE)",
        }),
    Adapter(
        name="logs-mizanpay.upload", paths=[_elastic("logs-mizanpay.upload-mizan")], canonical="false",
        select={
            "record_key": "s_(j,'$._id')", "ts": "ts_(" + E("@timestamp") + ")", "host": "'web01'",
            "src_ip": E("network.forwarded_ip"), "ua": E("user_agent.original"),
            "target": E("mizanpay.saved_path"), "hash": E("file.hash.sha256"), "cmd": E("file.name"),
            "action": E("event.action"), "status": E("mizanpay.decision"), "outcome": E("event.outcome"),
            "corr_id": E("mizanpay.request_id"),
        }),

    # --- Network flows ---------------------------------------------------------
    Adapter(
        name="zeek-conn", paths=["Network Logs & PCAPs/*/zeek/*/conn.log"],
        select={
            "record_key": "regexp_extract(f, 'Network Logs & PCAPs/([^/]+/zeek/[^/]+)/', 1) || '/' || s_(j,'$.uid')",
            "ts": "make_timestamp(CAST(CAST(json_extract_string(j,'$.ts') AS DOUBLE) * 1000000 AS BIGINT))",
            "host": "regexp_extract(f, '/zeek/pcap-[^-]+-([a-z0-9]+?)[bc]?/conn.log', 1)",
            "src_ip": "s_(j,'$.\"id.orig_h\"')", "src_port": "i_(j,'$.\"id.orig_p\"')",
            "dst_ip": "s_(j,'$.\"id.resp_h\"')", "dst_port": "i_(j,'$.\"id.resp_p\"')",
            "app": "s_(j,'$.service')", "action": "s_(j,'$.proto')",
            "status": "s_(j,'$.conn_state')", "corr_id": "s_(j,'$.uid')",
            "dur_ms": "try_cast(json_extract_string(j,'$.duration') AS DOUBLE) * 1000",
            "outcome": "'n/a'",
        }),

    *ZEEK_PROTOCOLS,
    *[a for a in TRIAGE if not a.quarantine],

    # --- Detectors: held back until the labels are frozen ----------------------
    Adapter(name="zeek-notice", paths=["Network Logs & PCAPs/*/zeek/*/notice.log"], quarantine=True,
            note="Zeek's own detections."),
    Adapter(name="zeek-weird", paths=["Network Logs & PCAPs/*/zeek/*/weird.log"], quarantine=True,
            note="Zeek's protocol-anomaly flags: a detector signal, not activity."),
    *[a for a in TRIAGE if a.quarantine],
    Adapter(name="suricata-eve", paths=["Network Logs & PCAPs/*/suricata/*/eve.json"], quarantine=True,
            note="Suricata IDS: alerts plus its own protocol records; the Zeek logs cover the latter."),
    Adapter(name="security-alerts", paths=["ELK Logs/ELASTIC-LIVE-20261207/security-alerts.ndjson.gz"],
            quarantine=True, select={"record_key": "s_(j,'$._id')"}),
    Adapter(name="logs-m365_defender.alert", paths=[_elastic("logs-m365_defender.alert-mizan")],
            quarantine=True, select={"record_key": "s_(j,'$._id')"}),
    Adapter(name="logs-m365_defender.incident", paths=[_elastic("logs-m365_defender.incident-mizan")],
            quarantine=True, select={"record_key": "s_(j,'$._id')"}),
    Adapter(name="logs-falco.events", paths=[_elastic("logs-falco.events-mizan")],
            quarantine=True, select={"record_key": "s_(j,'$._id')"},
            note="Falco is a rule-based detector; quarantined with the other alert streams."),
]


def by_name(name):
    for a in ADAPTERS:
        if a.name == name:
            return a
    raise KeyError(name)
