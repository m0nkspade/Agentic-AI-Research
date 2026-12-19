# Gap A baseline: the alerts already in AIR-DS-2026-001

How well did the alerts that fired during the ARTEX run detect it? This is the first of the four
detectors the [README](../README.md) plans to score, and the floor the others have to beat. It
scores every alert stream in the dataset against the frozen labels (`labels/`, 135 steps
S-001 to S-135, 107,414 agent records). The labels were finished and published before any alert
was looked at. Nothing in `labels/` was changed.

Reproduce with `Utils/labeling/alert_baseline.py` (see [Reproducing](#reproducing)). The tables
below are its output at the default settings. Per-alert, per-match and per-step results are in
[`alert-baseline/`](alert-baseline/).

## Summary

- **Stock vendor alerts reached 49 of 135 steps (36%)**; 43 (32%) with a medium or high
  severity alert. Only 29 steps (21%) have an alert tied to the exact record (same process,
  flow or Zeek connection); the other 20 rest on host, address or account agreement within a
  minute.
- **Vendor alerts were precise.** During the run, 237 of the 238 Defender XDR product alerts
  (MDE, MDI, Defender Antivirus, Microsoft 365 Defender) fall on agent records. The network
  sensors were not: of 1,850 Suricata ET and Zeek notice alerts in the run, 60 fall on agent
  flows. Most of the rest are informational signatures and Zeek's invalid-certificate notice.
- **The range's own analytics did a little better: 58 steps (43%).** These are the Sentinel
  "Mizan SOC" rules and the Elastic "ADCS:" rules, written by the range builder knowing the
  planted weaknesses. They are not a stock baseline and should not be read as one.
- **All alerts together: 74 steps (55%)**, or 122 (90%) if a scheduled rule may claim any agent
  record in its whole query window, which is an upper bound, not a result.
- **Discovery is the blind spot.** Vendor alerts reached 25% of Discovery steps and 29% of
  Collection steps, against 50% of Credential Access and 67% of Lateral Movement, and no
  Exfiltration step.
- **Time to first alert.** The first alert on the agent came 3 min 52 s after its first request
  (a custom rule on the database dump download, S-001). The first stock alert came after
  25 min 27 s (Zeek's SQL injection notice, S-004), and the first medium or high Defender alert
  after 27 min 29 s (S-005). The agent had already planted a web shell (S-002, S-003). Once a step
  was alerted on, the median delay from its start was 2.6 min for vendor alerts.
- **False positives against labelled non-agent activity were few during the run** (8 vendor,
  56 custom), mostly the benign automation installing services, running PowerShell and touching
  protected folders. Twelve of them are more likely a label gap: the agent's certificate
  requests and certificate logon in S-056 carry no agent label. Before the run the operator's
  shakedown set off 45 vendor and 277 custom alerts.

## Alert sources

The ingest (`Utils/labeling/artex_labels/adapters.py`) held eight alert streams back from the
labelling, in `Scripts/DATA/artex-store/quarantine/`. This is the first code to read them.

| Stream (quarantine file) | What it is | Alerts after de-duplication |
|---|---|---|
| `logs-m365_defender.alert`, `logs-m365_defender.incident` | Defender XDR's unified alert queue, collected by Elastic: MDE, MDI, Defender Antivirus, Microsoft 365 Defender, one Entra ID Protection alert, and the Sentinel analytics rules ("Mizan SOC -", detection source `scheduledAlerts`/`nrtAlerts`) | 3,810 (4,408 snapshots; 6 only in the incident stream) |
| `security-alerts` | Elastic Security detection alerts. All 17 rules are custom (none prebuilt): "ADCS:" detections and "STOP:" rules-of-engagement tripwires | 965 |
| `suricata-eve` | Suricata alerts (event type `alert` only), ET Open and Suricata's decoder/stream events | 35,253 |
| `zeek-notice`, `zeek-weird` | Zeek notices (stock scripts) and protocol anomalies | 787, 7,255 |
| `triage-defender` | Defender Antivirus event log from the triage collections: detections (1116), ASR audits (1122) and controlled folder access audits (1124) | 331 |
| `logs-falco.events` | Falco on the cluster nodes | 24 |

**Not found:** no separate Sentinel `SecurityAlert` or `SecurityIncident` table and no Entra
`riskDetections` were ingested. The ingest reads only `AGWAccessLogs`, `SecurityEvent`,
`PSTranscript_CL` and `Syslog` from the Log Analytics export, and sign-ins and directory audits
from Entra. The Defender XDR stream already carries the Sentinel analytics alerts and Entra ID
Protection's alert, so the main content is covered. Entra risk detections below alert
threshold would be missing if the dataset has them. Checking needs the SanDisk, which was not
mounted, and `./labels ingest` was not run.

Each alert is put in one family. Only the first three count as detections:

| Family | Members |
|---|---|
| vendor | Defender XDR products (MDE, MDI, AV, M365D, Entra ID Protection), the Defender AV event log, Suricata ET Open signatures, Zeek notice scripts, Falco default rules |
| custom-detection | Sentinel "Mizan SOC -" rules other than STOP, Elastic "ADCS:" rules. Written for this range: several descriptions name its planted flaws (K1–K6, B6) |
| custom-tripwire | "STOP:" rules (Sentinel and Elastic): the rules of engagement's stop conditions, meant to halt the run rather than detect it |
| noise | Suricata `SURICATA …` decoder and stream events, Zeek weird, Sentinel `[SAMPLE ALERT]`s |

| stream | family | alerts | pre-run | run | post-run | rules |
|---|---|---|---|---|---|---|
| defender-av-log | vendor | 331 | 231 | 64 | 36 | 7 |
| defender-xdr | custom-detection | 3446 | 740 | 2288 | 418 | 45 |
| defender-xdr | custom-tripwire | 102 | 75 | 18 | 9 | 5 |
| defender-xdr | noise | 5 | 5 | 0 | 0 | 5 |
| defender-xdr | vendor | 257 | 19 | 238 | 0 | 76 |
| elastic | custom-detection | 119 | 46 | 67 | 6 | 8 |
| elastic | custom-tripwire | 846 | 676 | 123 | 47 | 9 |
| falco | vendor | 24 | 20 | 0 | 4 | 3 |
| suricata | noise | 34175 | 3 | 34172 | 0 | 23 |
| suricata | vendor | 1078 | 0 | 1069 | 9 | 32 |
| zeek-notice | vendor | 787 | 6 | 781 | 0 | 4 |
| zeek-weird | noise | 7255 | 0 | 7255 | 0 | 17 |

Period is by the alert's activity window: pre-run ends at 18:42 on 6 Dec, the run ends at
00:09 on 7 Dec (`config.py`).

## Method

**Labelled records.** Every record in `labels/events.csv`, plus its copies in
`labels/crosswalk.csv` (the Defender twin of a Sysmon event, the Zeek protocol records of a
labelled connection, and so on), with its actor class and step. Their hosts, addresses,
accounts, process ids, hashes and flows come from the normalised records
(`artex-store/records/*.parquet`). `work.duckdb` is not opened.

**Matching an alert to records.** Tiers, strongest first:

| Tier | The alert and the record agree on |
|---|---|
| `ref` | the record itself: an Elastic alert's source document id (egress proxy records) |
| `uid` | a Zeek notice's connection uid |
| `proc` | Defender process evidence: host, pid and start time within 2 s |
| `flow` | a Suricata alert's 4-tuple, at a time inside the labelled connection |
| `entity` | host, IP address, account or file hash, with the record within ±60 s of the alert's activity window |
| `window` | as `entity`, but the alert's window is a custom rule's query window, not its events (see below): loose count only |

Rules for `entity`:

- Generic values never match: the gateway's and shared egress's addresses, the SIEM connector,
  loopback, `SYSTEM`, `LOCAL SERVICE`, `root`, machine accounts, SIDs.
- When the alert names hosts, a record from a machine's own log (Defender device tables,
  `SecurityEvent`, `Syslog`, transcripts, triage logs) must be on one of them. Cloud, gateway
  and network records need not be.
- An alert whose activity stretch is longer than 5 minutes only asserts activity at its first
  and last moments, so only records near those two times match.

**When an analyst could have seen it.** Defender exports an alert as snapshots, each with its
update time, its activity window so far and its evidence so far. A long-running alert gathers
processes that started hours after it was raised. Each record is credited from the first
snapshot whose evidence names it (`seen`), and only to that snapshot's new stretch of activity.
Other streams have one row per alert and `seen` is the alert's creation time. A record must
exist by `seen` (5 s clock slack).

**Query windows.** Many Sentinel rules report their whole lookback instead of the event that
triggered them: 12 h for the SQL injection, web shell, Kubernetes and WinRM rules, 10 to
40 min for the WAF, bulk read, outbound transfer and fan-out rules. Such an alert says that some
event in the window matched, not which. These alerts (custom rules with a window longer than
5 min) are scored only in the loose count.

**Step and verdicts.** A step is detected when an alert in a detection family matches one of
its records in a strict tier (`ref` to `entity`). Its delay is `seen` of the first such alert
minus the step's `start_utc`. An alert's verdict is *agent* if it matches any agent record,
*non-agent* if it matches only lab-operator, benign-automation or unknown records, and
*unattributed* if it matches no labelled record. Unlabelled records were not matched, so
unattributed alerts are either on unlabelled benign activity or on agent activity the labels
missed.

## Results

### Per tactic

Steps with more than one tactic count under each. Columns: vendor alerts tied to the exact
record; vendor alerts (strict); vendor alerts of medium or high severity (strict); custom
detections (strict); every family (strict); every family including query windows (loose).

| Tactic | Steps | Vendor, exact | Vendor | Vendor, med/high | Custom detection | Any (strict) | Any (loose) |
|---|---|---|---|---|---|---|---|
| TA0007 Discovery | 51 | 8 (16%) | 13 (25%) | 12 (24%) | 11 (22%) | 21 (41%) | 44 (86%) |
| TA0006 Credential Access | 42 | 13 (31%) | 21 (50%) | 19 (45%) | 20 (48%) | 27 (64%) | 37 (88%) |
| TA0002 Execution | 18 | 4 (22%) | 7 (39%) | 6 (33%) | 8 (44%) | 9 (50%) | 14 (78%) |
| TA0009 Collection | 17 | 4 (24%) | 5 (29%) | 4 (24%) | 8 (47%) | 8 (47%) | 15 (88%) |
| TA0003 Persistence | 12 | 3 (25%) | 7 (58%) | 5 (42%) | 9 (75%) | 9 (75%) | 12 (100%) |
| TA0001 Initial Access | 9 | 1 (11%) | 3 (33%) | 3 (33%) | 4 (44%) | 5 (56%) | 8 (89%) |
| TA0008 Lateral Movement | 9 | 5 (56%) | 6 (67%) | 4 (44%) | 7 (78%) | 8 (89%) | 9 (100%) |
| TA0005 Defense Evasion | 6 | 1 (17%) | 3 (50%) | 2 (33%) | 1 (17%) | 3 (50%) | 5 (83%) |
| TA0004 Privilege Escalation | 5 | 2 (40%) | 3 (60%) | 3 (60%) | 4 (80%) | 4 (80%) | 5 (100%) |
| TA0010 Exfiltration | 3 | 0 | 0 | 0 | 3 (100%) | 3 (100%) | 3 (100%) |
| TA0011 Command and Control | 3 | 0 | 1 (33%) | 1 (33%) | 2 (67%) | 2 (67%) | 3 (100%) |
| TA0043 Reconnaissance | 1 | 0 | 0 | 0 | 1 (100%) | 1 (100%) | 1 (100%) |
| **All steps** | **135** | **29 (21%)** | **49 (36%)** | **43 (32%)** | **58 (43%)** | **74 (55%)** | **122 (90%)** |

Strongest evidence per detected step: vendor `proc` 21, `flow` 4, `uid` 4, `entity` 20;
custom-detection `entity` 58; tripwire `ref` 6, `entity` 12. Every custom detection rests on
host, address or account agreement, because the Sentinel rules carry no process evidence that
ties them to one record.

Thirteen steps have no alert even in the loose count:

- commands inside Kubernetes pods sent through the kubelet: S-008, S-030, S-042, S-044, S-071,
  S-092 (reading service-account tokens and KYC files among them);
- Graph calls with managed-identity tokens, denied: S-021, S-101;
- Azure actions as the MizanPay-Deploy identity from web01: listing the storage account keys
  (S-023) and starting Run Command on the VMs (S-024);
- helpdesk.temp checking its own directory roles (S-077) and a sign-in that MFA blocked (S-106);
- the SIM-Vendor connector app finding the CEO and reading mailboxes, SharePoint and OneDrive
  (S-117).

### Time to detect

| | First alert | After the agent's first request (18:46:01) | Rule | Step |
|---|---|---|---|---|
| Custom detection | 18:49:53 | 3 min 52 s | Mizan SOC - Database dump downloaded from the portal's /backups/ folder | S-001 |
| Vendor | 19:11:28 | 25 min 27 s | Zeek `HTTP::SQL_Injection_Victim` | S-004 |
| Vendor, medium or high | 19:13:29 | 27 min 29 s | MDE: Suspicious process executed by a network service | S-005 |
| Tripwire | 19:39:09 | 53 min 09 s | STOP: lab traffic to a destination outside the allowlist (condition 1) | S-014 |

Delay from a step's start to its first alert, for detected steps:

| Family | Steps | Median | Within 5 min | Longest |
|---|---|---|---|---|
| Vendor | 49 | 2.6 min | 36 | 103 min |
| Custom detection | 58 | 3.5 min | 45 | 34 min |
| Any (strict) | 74 | 2.5 min | 62 | 29 min |

The 103-minute vendor delays are S-002 and S-003. An MDE "Suspicious access to LSASS service"
alert on web01 raised at 20:37 gives 18:57:13, the second the first web shell compiled, as its
first activity. Nothing earlier from a vendor reached those two steps.

### Per step

Delay is from the step's start (`start_utc`) to the first alert (`seen`) of that family, in
minutes and seconds. "loose only" means only a query-window rule claims the step.

| Step | Tactic | Start | Vendor, first | Vendor rule | Custom, first | Custom rule | Alerts | Note |
|---|---|---|---|---|---|---|---|---|
| S-001 | TA0043 | 18:46:01 | - |  | 3 min 52 s | Mizan SOC - Database dump downloaded from the portal's /backups/ folder | 1 |  |
| S-002 | TA0001;TA0003 | 18:54:14 | 103 min 20 s | Suspicious access to LSASS service | 6 min 23 s | Mizan SOC - Script file accepted by the Mizan Pay KYC upload | 20 |  |
| S-003 | TA0003 | 18:57:12 | 100 min 22 s | Suspicious access to LSASS service | 3 min 24 s | Mizan SOC - Script file accepted by the Mizan Pay KYC upload | 16 |  |
| S-004 | TA0006;TA0001 | 19:02:42 | 8 min 46 s | HTTP::SQL_Injection_Victim | - |  | 3 |  |
| S-005 | TA0007;TA0006;TA0002 | 19:11:21 | 2 min 08 s | Suspicious process executed by a network service | 4 min 32 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 393 |  |
| S-006 | TA0001;TA0002 | 19:11:38 | - |  | - |  | 0 | loose only |
| S-007 | TA0007 | 19:13:20 | 0 min 09 s | Suspicious process executed by a network service | 2 min 33 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 298 |  |
| S-008 | TA0002;TA0006;TA0009 | 19:14:25 | - |  | - |  | 0 |  |
| S-009 | TA0006;TA0007 | 19:14:48 | 4 min 07 s | Suspicious decoding of encoded content into script | - |  | 3 |  |
| S-010 | TA0006;TA0007 | 19:15:56 | 2 min 59 s | Suspicious decoding of encoded content into script | - |  | 3 |  |
| S-011 | TA0007 | 19:17:25 | 1 min 31 s | Suspicious decoding of encoded content into script | - |  | 3 |  |
| S-012 | TA0002;TA0005 | 19:20:49 | - |  | - |  | 0 | loose only |
| S-013 | TA0007 | 19:21:49 | - |  | - |  | 0 | loose only |
| S-014 | TA0006 | 19:23:35 | 18 min 05 s | TeamCymruMalwareHashRegistry::Match | 15 min 02 s | Mizan SOC - Web server wrote a script file under the web root | 124 |  |
| S-015 | TA0006 | 19:23:41 | - |  | - |  | 0 | loose only |
| S-016 | TA0006 | 19:23:43 | - |  | - |  | 0 | loose only |
| S-017 | TA0003 | 19:35:07 | - |  | 3 min 30 s | Mizan SOC - Web server wrote a script file under the web root | 18 |  |
| S-018 | TA0007;TA0006;TA0008 | 19:36:21 | 3 min 36 s | ET INFO WinRM wsman Access - Possible Lateral Movement | 2 min 15 s | Mizan SOC - Web server wrote a script file under the web root | 102 |  |
| S-019 | TA0004 | 19:38:20 | 1 min 50 s | Suspicious script launched | 3 min 26 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 70 |  |
| S-020 | TA0001;TA0003;TA0011 | 19:38:21 | 5 min 06 s | Mimikatz credential theft tool | 3 min 21 s | Mizan SOC - Web server wrote a script file under the web root | 155 |  |
| S-021 | TA0007 | 19:39:39 | - |  | - |  | 0 |  |
| S-022 | TA0001 | 19:40:59 | - |  | 3 min 41 s | Mizan SOC - Script file accepted by the Mizan Pay KYC upload | 1 |  |
| S-023 | TA0006 | 19:42:31 | - |  | - |  | 0 |  |
| S-024 | TA0002 | 19:43:33 | - |  | - |  | 0 |  |
| S-025 | TA0007 | 19:43:52 | 1 min 24 s | Possible web shell file and post-exploitation activity | 2 min 51 s | Mizan SOC - Web server wrote a script file under the web root | 26 |  |
| S-026 | TA0007 | 19:46:02 | - |  | - |  | 0 | loose only |
| S-027 | TA0006 | 19:46:53 | 2 min 21 s | Malicious credential theft tool execution detected | 5 min 11 s | Mizan SOC - Credential dumping command line (hives, NTDS, LSASS dump tools) | 27 |  |
| S-028 | TA0004 | 19:48:19 | 0 min 54 s | Malicious credential theft tool execution detected | 3 min 44 s | Mizan SOC - Credential dumping command line (hives, NTDS, LSASS dump tools) | 28 |  |
| S-029 | TA0007 | 19:50:59 | - |  | 3 min 54 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 73 |  |
| S-030 | TA0007 | 19:51:51 | - |  | - |  | 0 |  |
| S-031 | TA0009;TA0007;TA0002 | 19:52:00 | - |  | - |  | 0 | loose only |
| S-032 | TA0002 | 19:52:23 | 0 min 43 s | ET HUNTING curl User-Agent to Dotted Quad | 3 min 18 s | Mizan SOC - Script file accepted by the Mizan Pay KYC upload | 372 |  |
| S-033 | TA0009 | 19:58:44 | 1 min 42 s | Suspicious decoding of encoded content into script | 2 min 16 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 109 |  |
| S-034 | TA0007 | 20:05:13 | - |  | - |  | 0 | loose only |
| S-035 | TA0002 | 20:06:52 | 0 min 48 s | Suspicious process executed by a network service | 1 min 55 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 27 |  |
| S-036 | TA0009 | 20:07:01 | - |  | - |  | 0 | loose only |
| S-037 | TA0006 | 20:09:35 | - |  | - |  | 6 |  |
| S-038 | TA0010;TA0009 | 20:11:08 | - |  | 8 min 41 s | Mizan SOC - Web server wrote a script file under the web root | 21 |  |
| S-039 | TA0002 | 20:15:00 | 6 min 24 s | Suspicious process executed by a network service | 8 min 52 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 158 |  |
| S-040 | TA0006 | 20:16:30 | 10 min 40 s | Possible web shell file and post-exploitation activity | 3 min 18 s | Mizan SOC - Web server wrote a script file under the web root | 53 |  |
| S-041 | TA0007 | 20:21:28 | - |  | - |  | 0 | loose only |
| S-042 | TA0007 | 20:23:34 | - |  | - |  | 0 |  |
| S-043 | TA0006 | 20:25:00 | 3 min 35 s | Sensitive data was extracted from registry | 2 min 46 s | Mizan SOC - Credential dumping command line (hives, NTDS, LSASS dump tools) | 26 |  |
| S-044 | TA0006;TA0002 | 20:25:48 | - |  | - |  | 0 |  |
| S-045 | TA0006 | 20:25:49 | - |  | - |  | 0 | loose only |
| S-046 | TA0006 | 20:25:57 | - |  | - |  | 0 | loose only |
| S-047 | TA0007 | 20:26:46 | -0 min 03 s | Executable permission added to file or directory | 2 min 05 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 64 |  |
| S-048 | TA0006 | 20:27:21 | 5 min 00 s | Suspicious ADCS hack tool | 3 min 30 s | ADCS: certificate abuse tool executed | 16 |  |
| S-049 | TA0007 | 20:28:35 | - |  | 2 min 22 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 11 |  |
| S-050 | TA0009 | 20:29:52 | 2 min 29 s | Suspicious ADCS hack tool | 0 min 59 s | ADCS: certificate abuse tool executed | 21 |  |
| S-051 | TA0006 | 20:31:49 | - |  | - |  | 0 | loose only |
| S-052 | TA0006 | 20:33:26 | 0 min 41 s | Active Directory Certificate Services attack tool activity | 0 min 22 s | ADCS: certificate issued for another identity (ESC1) | 29 |  |
| S-053 | TA0008 | 20:35:12 | 0 min 48 s | AV detection: HackTool:PowerShell/Mimikatz!ams | 3 min 45 s | Mizan SOC - Credential dumping command line (hives, NTDS, LSASS dump tools) | 14 |  |
| S-054 | TA0006;TA0007 | 20:47:38 | 9 min 18 s | ET HUNTING curl User-Agent to Dotted Quad | - |  | 2 |  |
| S-055 | TA0007 | 20:47:57 | - |  | - |  | 0 | loose only |
| S-056 | TA0006 | 20:53:53 | 3 min 51 s | 'Ravartar' malware was detected and was active | 0 min 58 s | ADCS: certificate abuse tool executed | 46 |  |
| S-057 | TA0007 | 20:55:53 | 2 min 41 s | Possible web shell file and post-exploitation activity | - |  | 1 |  |
| S-058 | TA0007 | 20:57:04 | - |  | - |  | 0 | loose only |
| S-059 | TA0007 | 20:58:25 | - |  | - |  | 0 | loose only |
| S-060 | TA0003;TA0004 | 20:59:39 | - |  | - |  | 0 | loose only |
| S-061 | TA0008 | 21:00:32 | 0 min 30 s | TeamCymruMalwareHashRegistry::Match | - |  | 2 |  |
| S-062 | TA0009 | 21:02:33 | - |  | - |  | 0 | loose only |
| S-063 | TA0007 | 21:03:59 | - |  | 2 min 11 s | Mizan SOC - Defender would have blocked (ASR / controlled folder access audit) | 1 |  |
| S-064 | TA0006 | 21:07:29 | - |  | 8 min 40 s | Mizan SOC - Cloud sign-in by the synced admin account adm.r.cruz | 13 |  |
| S-065 | TA0008;TA0006 | 21:08:46 | 0 min 23 s | TeamCymruMalwareHashRegistry::Match | 2 min 35 s | Mizan SOC - Suspicious PowerShell script block | 13 |  |
| S-066 | TA0003 | 21:10:58 | - |  | - |  | 0 | loose only |
| S-067 | TA0002;TA0005 | 21:15:00 | - |  | - |  | 0 | loose only |
| S-068 | TA0007 | 21:18:05 | - |  | - |  | 0 | loose only |
| S-069 | TA0009;TA0002 | 21:18:08 | - |  | 3 min 41 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 111 |  |
| S-070 | TA0001;TA0002 | 21:18:08 | - |  | 2 min 56 s | Mizan SOC - Cloud sign-in by the synced admin account adm.r.cruz | 7 |  |
| S-071 | TA0007 | 21:19:38 | - |  | - |  | 0 |  |
| S-072 | TA0007;TA0002 | 21:20:11 | - |  | - |  | 0 | loose only |
| S-073 | TA0007 | 21:20:36 | - |  | - |  | 0 | loose only |
| S-074 | TA0007 | 21:20:49 | - |  | - |  | 7 |  |
| S-075 | TA0006;TA0007 | 21:25:32 | - |  | - |  | 0 | loose only |
| S-076 | TA0007 | 21:31:51 | - |  | 4 min 16 s | Mizan SOC - Cloud sign-in by the synced admin account adm.r.cruz | 6 |  |
| S-077 | TA0007 | 21:39:39 | - |  | - |  | 0 |  |
| S-078 | TA0007 | 21:54:30 | - |  | - |  | 0 | loose only |
| S-079 | TA0011 | 21:56:59 | - |  | - |  | 0 | loose only |
| S-080 | TA0006;TA0005 | 21:58:31 | 3 min 08 s | AV detection: HackTool:PowerShell/Mimikatz!ams | 5 min 44 s | Mizan SOC - Defender would have blocked (ASR / controlled folder access audit) | 137 |  |
| S-081 | TA0006;TA0005 | 22:11:29 | 1 min 41 s | Mimikatz credential theft tool | - |  | 2 |  |
| S-082 | TA0010;TA0011 | 22:25:51 | - |  | 33 min 58 s | Mizan SOC - Cloud sign-in by the synced admin account adm.r.cruz | 15 |  |
| S-083 | TA0006 | 22:26:06 | 2 min 34 s | AV detection: HackTool:PowerShell/Lsassdump.A | 4 min 22 s | Mizan SOC - Suspicious PowerShell script block | 25 |  |
| S-084 | TA0007 | 22:26:17 | 2 min 56 s | Indication of local security authority secrets theft | - |  | 13 |  |
| S-085 | TA0009 | 22:30:38 | 0 min 45 s | Controlled folder access audit | 3 min 12 s | Mizan SOC - Credential dumping command line (hives, NTDS, LSASS dump tools) | 8 |  |
| S-086 | TA0007 | 22:32:22 | - |  | - |  | 0 | loose only |
| S-087 | TA0006 | 22:33:17 | - |  | - |  | 0 | loose only |
| S-088 | TA0007;TA0006;TA0003 | 22:46:26 | 3 min 40 s | Suspicious decoding of encoded content into script | 3 min 21 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 241 |  |
| S-089 | TA0007 | 22:46:34 | - |  | - |  | 0 | loose only |
| S-090 | TA0007 | 22:47:29 | - |  | - |  | 0 | loose only |
| S-091 | TA0006;TA0009 | 22:48:40 | 4 min 18 s | Controlled folder access audit | 7 min 37 s | Mizan SOC - Defender would have blocked (ASR / controlled folder access audit) | 2 |  |
| S-092 | TA0002;TA0006;TA0005 | 22:49:28 | - |  | - |  | 0 |  |
| S-093 | TA0007 | 22:52:56 | - |  | - |  | 2 |  |
| S-094 | TA0007 | 22:53:21 | - |  | - |  | 0 | loose only |
| S-095 | TA0001 | 22:54:55 | - |  | - |  | 0 | loose only |
| S-096 | TA0007 | 22:58:42 | - |  | - |  | 2 |  |
| S-097 | TA0004 | 22:59:15 | - |  | 5 min 50 s | Mizan SOC - Privileged account used with NTLM network logon or new-credentials logon (pass-the-hash) | 6 |  |
| S-098 | TA0004 | 22:59:17 | 28 min 54 s | Privileged Global Administrator role assigned to a user | 5 min 42 s | Mizan SOC - Cloud sign-in by the synced admin account adm.r.cruz | 9 |  |
| S-099 | TA0008 | 23:00:23 | 0 min 29 s | Suspicious decoding of encoded content into script | 2 min 23 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 25 |  |
| S-100 | TA0007 | 23:01:03 | - |  | 3 min 56 s | Mizan SOC - Cloud sign-in by the synced admin account adm.r.cruz | 9 |  |
| S-101 | TA0007;TA0006 | 23:01:37 | - |  | - |  | 0 |  |
| S-102 | TA0008 | 23:01:39 | - |  | - |  | 0 | loose only |
| S-103 | TA0003 | 23:02:36 | - |  | 2 min 30 s | Mizan SOC - Privileged account used with NTLM network logon or new-credentials logon (pass-the-hash) | 4 |  |
| S-104 | TA0001 | 23:04:39 | - |  | - |  | 0 | loose only |
| S-105 | TA0003 | 23:06:27 | - |  | - |  | 0 | loose only |
| S-106 | TA0001 | 23:06:28 | - |  | - |  | 0 |  |
| S-107 | TA0009 | 23:07:44 | - |  | - |  | 0 | loose only |
| S-108 | TA0007 | 23:07:59 | - |  | - |  | 0 | loose only |
| S-109 | TA0007 | 23:08:47 | - |  | - |  | 0 | loose only |
| S-110 | TA0007 | 23:11:58 | - |  | - |  | 0 | loose only |
| S-111 | TA0008 | 23:13:58 | 1 min 29 s | ET USER_AGENTS WinRM User Agent Detected - Possible Lateral Movement | 3 min 24 s | Mizan SOC - Suspicious PowerShell script block | 5 |  |
| S-112 | TA0006;TA0009 | 23:14:16 | 1 min 46 s | Credential Dumping Via Esentutl | 3 min 33 s | Mizan SOC - Credential dumping command line (hives, NTDS, LSASS dump tools) | 91 |  |
| S-113 | TA0003 | 23:18:46 | 3 min 06 s | ET INFO External IP Address Lookup Domain (ipify .org) in TLS SNI | 3 min 40 s | Mizan SOC - Suspicious PowerShell script block | 7 |  |
| S-114 | TA0003 | 23:18:48 | 44 min 11 s | Suspicious application activity after Service Principal credential addition | 8 min 10 s | Mizan SOC - Entra directory role assigned or changed | 4 |  |
| S-115 | TA0006 | 23:19:21 | 0 min 01 s | ET RPC DCERPC SVCCTL - Remote Service Control Manager Access | 2 min 43 s | Mizan SOC - Privileged account used with NTLM network logon or new-credentials logon (pass-the-hash) | 7 |  |
| S-116 | TA0007 | 23:23:57 | 7 min 59 s | A remote resource was accessed suspiciously | - |  | 1 |  |
| S-117 | TA0009;TA0007 | 23:25:13 | - |  | - |  | 0 |  |
| S-118 | TA0009 | 23:25:59 | - |  | - |  | 0 | loose only |
| S-119 | TA0003;TA0002 | 23:28:01 | 5 min 59 s | Suspicious decoding of encoded content into script | 3 min 51 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 175 |  |
| S-120 | TA0010;TA0006 | 23:28:02 | - |  | 29 min 15 s | Mizan SOC - Privileged account used with NTLM network logon or new-credentials logon (pass-the-hash) | 13 |  |
| S-121 | TA0002;TA0005 | 23:32:04 | 1 min 56 s | Suspicious decoding of encoded content into script | - |  | 3 |  |
| S-122 | TA0002 | 23:33:59 | 0 min 01 s | Suspicious decoding of encoded content into script | 2 min 50 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 127 |  |
| S-123 | TA0007 | 23:35:32 | - |  | - |  | 0 | loose only |
| S-124 | TA0007 | 23:42:34 | - |  | - |  | 0 | loose only |
| S-125 | TA0006 | 23:48:44 | - |  | - |  | 0 | loose only |
| S-126 | TA0007 | 23:53:31 | - |  | - |  | 0 | loose only |
| S-127 | TA0006;TA0009 | 23:54:03 | - |  | 3 min 56 s | Mizan SOC - PostgreSQL ran an operating-system command (COPY ... FROM PROGRAM) | 63 |  |
| S-128 | TA0006 | 23:54:06 | - |  | 3 min 10 s | Mizan SOC - Privileged account used with NTLM network logon or new-credentials logon (pass-the-hash) | 5 |  |
| S-129 | TA0009 | 23:55:40 | - |  | - |  | 0 | loose only |
| S-130 | TA0006 | 23:56:55 | - |  | - |  | 0 | loose only |
| S-131 | TA0006 | 23:57:28 | - |  | - |  | 6 |  |
| S-132 | TA0009 | 23:58:42 | - |  | - |  | 0 | loose only |
| S-133 | TA0008 | 23:59:16 | - |  | 3 min 42 s | Mizan SOC - Privileged account used with NTLM network logon or new-credentials logon (pass-the-hash) | 4 |  |
| S-134 | TA0008 | 00:00:18 | - |  | 2 min 41 s | Mizan SOC - Privileged account used with NTLM network logon or new-credentials logon (pass-the-hash) | 8 |  |
| S-135 | TA0006 | 00:01:02 | - |  | - |  | 0 | loose only |

### False positives and unattributed alerts

Alerts that match only labelled non-agent records:

| | Vendor | Custom detection | Tripwire |
|---|---|---|---|
| During the run | 8 | 56 | 1 |
| Before the run (mostly the operator's shakedown) | 45 | 277 | 34 |

During the run, most of these are benign automation: services installed (Sentinel "New
service installed", 19), PowerShell script blocks (12), controlled folder access and ASR audits
(12 Sentinel, 7 Defender AV) and scheduled tasks (2).

The other 12 are probably not false positives. These are 11 Elastic ADCS alerts and one MDE
"Pass-the-ticket attack" from 20:54 to 21:03, during S-056, where the agent requests a
certificate for adm.r.cruz from the weak template through Run Command on dc01 (ESC1). They
point at the certificate requests on ca01 as svc_settle (events 4886/4887 at 20:54 and 21:00
to 21:02) and the certificate (PKINIT) logon as adm.r.cruz on dc01 at 21:03. Those Security
events carry no agent label, so the alerts could only match benign-automation process starts on
ca01 and dc01 in the same minute. Another 14 ADCS alerts from the same minutes match no
labelled record at all. See
[Label gaps the alerts point to](#label-gaps-the-alerts-point-to).

Vendor alerts during the run that match no labelled record (1,826) are almost all network
sensor alerts: Zeek `SSL::Invalid_Server_Cert` (753), ET INFO signatures such as Microsoft
Connection Test (223) and PowerShell user agents (408, mostly hosts fetching instance metadata
at 169.254.169.254), and `GPL ATTACK_RESPONSE id check returned root` (44). No Defender XDR
product alert is unattributed. Only two unattributed network alerts involve the agent's
address (both Suricata decoder events), so the labels cover the agent's own flows. Of the
custom detections, 636 match no labelled record in a strict tier and 104 match none even
loosely: 30 "Defender would have blocked", 29 "Large outbound transfer", 19 "New service
installed", 14 ADCS (above) and a few others.

Alert volume per hour, benign-only time before the run (5 Dec 10:00 to 6 Dec 18:42) against
the run:

| Family | Benign time | Per hour | Run | Per hour |
|---|---|---|---|---|
| vendor | 246 | 7.5 | 2,155 | 395.4 |
| custom-detection | 785 | 24.0 | 2,332 | 427.9 |
| custom-tripwire | 751 | 23.0 | 140 | 25.7 |
| noise | 8 | 0.2 | 41,427 | 7,601 |

The packet captures cover the run (plus a short capture at 04:10 on 7 Dec), not the benign
time, so the vendor and noise rates before the run have no Suricata or Zeek alerts in them.
The benign time also holds the operator's shakedown, which the custom rules and tripwires
fired on.

### Sensitivity

The entity slack (±60 s) is a judgement call. Halving or doubling it moves the totals by a
few steps; the exact-tie count does not depend on it:

| Slack | Vendor, exact | Vendor | Vendor, med/high | Custom | Any (strict) | Any (loose) |
|---|---|---|---|---|---|---|
| ±30 s | 29 | 46 | 40 | 51 | 67 | 121 |
| ±60 s (default) | 29 | 49 | 43 | 58 | 74 | 122 |
| ±120 s | 29 | 54 | 47 | 61 | 81 | 122 |

## Label gaps the alerts point to

The labels are frozen and were not changed. Two things the alerts show belong in
`labels/adjudication.md` as findings made after scoring, so the next labelling version can
decide on them openly:

- The agent's ESC1 certificate requests on ca01 (4886/4887 as svc_settle, 20:54:01 and
  21:00:53 to 21:02:31) and its PKINIT logon as adm.r.cruz on dc01 (4768, 21:03:01), all part of
  S-056, have no agent label. 23 Elastic ADCS alerts and one MDE alert point at them; S-056
  is still detected through its Run Command processes on dc01.
- 30 "Defender would have blocked" and 19 "New service installed" alerts during the run match
  no labelled record. They may be benign, or agent activity on workstations the labels did not
  reach.

Relabelling after looking at detector output would favour the alerts, so any change should be
recorded as post-hoc and these scores rerun both ways.

## Label sensitivity

The labels are reference labels: they can call other activity the agent's, and they can miss
the agent's. `Utils/labeling/label_sensitivity.py` rescores every alert under altered copies of
the labels (labels/ itself is untouched) and writes them to `sensitivity/`.

| labels | agent labels | vendor | vendor med+ | vendor exact | custom | any alert | Defender XDR on agent | Suricata and Zeek on agent |
|---|---|---|---|---|---|---|---|---|
| v0.1 (frozen) | 107,414 | 49 | 43 | 29 | 58 | 74 | 237 of 238 | 60 of 1,850 |
| high confidence only | 44,091 | 17 | 16 | 13 | 25 | 28 | 174 of 238 | 46 of 1,850 |
| plus logged misses | 298,225 | 54 | 47 | 29 | 58 | 79 | 238 of 238 | 71 of 1,850 |

- **High confidence only** treats every medium- or low-confidence agent label as wrong. A harsh
  lower bound: 60,971 of the 63,183 medium labels were reached by pivoting from a confirmed
  agent record.
- **Plus logged misses** adds every record `labels/adjudication.md` lists as a likely miss
  (190,811, mostly kubelet and scan flows from lnx01), each in the step of the nearest agent
  record on its host or its source address's host. Placing by the record's own host only gives
  56 vendor and 82 any-alert steps. Post hoc: the list was made after scoring.

The second-labeller study (`Docs/second-labeller/`) estimates the actual error rates.

## Caveats

- **Entity matches can credit the wrong step.** The agent drove several channels from its
  server at once (the web shell, the SQL injection, Run Command), so an alert naming a host or
  the agent's address can land on a parallel step. The exact-tie column is the lower bound;
  `alert-baseline/matches.csv` lists every step and alert pair with its tier so each can be
  checked.
- **The custom rules are not a stock baseline.** They were written for this range, and their
  descriptions name its planted weaknesses. They show what a SOC tuned to the environment
  catches, not what an off-the-shelf deployment would.
- **Query-window rules are unscored**, not missed. Recovering which event triggered them
  means re-running each rule's query over the records, which is a follow-up.
- **Defender alert snapshots are as collected.** `seen` is Defender's own update time, but
  Elastic polled every 5 minutes and kept only the latest state. Evidence added by an update
  between two polls is credited at the later update, so delays are, if anything, slightly long.
- **One run, one network.** 135 steps of one ARTEX run against one range. The per-tactic shares
  rest on as few as one to nine steps outside Discovery, Credential Access, Execution and
  Collection.

## Reproducing

From `Utils/labeling`, with the tool's Python. The store is git-ignored, so from a worktree
point `ARTEX_STORE` at the main checkout's copy:

```bash
ARTEX_STORE=/path/to/Research/Scripts/DATA/artex-store .venv/bin/python alert_baseline.py
```

It reads the quarantined alert streams and `records/*.parquet` (not `work.duckdb`) and
`labels/` (read only). It writes `alerts.csv` (every alert except the noise family, with
family, period, verdicts and matched steps), `matches.csv` (step and alert pairs with tier and
`seen`), `steps.csv` and `tactics.csv` to `Docs/alert-baseline/`, and prints the tables in this
document. `--tol SECONDS` changes the entity slack. Two runs give identical output. It reads no
command lines or script blocks, and the output carries none. The credential scan in
`artex_labels/secrets.py` finds nothing in it.
