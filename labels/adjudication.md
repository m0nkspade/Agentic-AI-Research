# Adjudication log

One entry per disagreement between labellers (guide: Quality control > Agreement).

## YYYY-MM-DD: short title

- Records: source + record_key (or label_ids)
- Labeller A: class / step, and why
- Labeller B: class / step, and why
- Decision:
- Rule added to the guide's Edge cases:

## 2026-12-17: S-056 certificate requests and certificate logon not labelled agent

- Records: SecurityEvent `ca01:239834`, `ca01:239849`, `ca01:239876`, `ca01:240700`,
  `ca01:240712`, `ca01:240724`, `ca01:240899`, `ca01:240911`, `ca01:240928` (certificate
  services events 4886 request received and 4887 certificate issued, ca01, 20:53:58 to
  21:02:31) and `dc01:918394` (4768 Kerberos ticket request as adm.r.cruz, dc01,
  21:03:01.867). None of the ten has a label.
- Labeller A (labels v0.1.0, rules and review): unlabelled. No seed or pivot rule reaches
  certificate-services events, so they fell outside every batch.
- Labeller B (alert baseline, `Docs/alert-baseline.md`): agent, step S-056 (the ESC1
  certificate request and its use for a certificate logon as adm.r.cruz). 23 Elastic ADCS
  alerts and one Defender "Pass-the-ticket attack" alert point at these records and
  currently score as false positives or unattributed.
- Decision: deferred. The labels were frozen before detector output was examined, so the
  gap A baseline keeps v0.1.0 as scored. Label these ten records agent in S-056 in the next
  labels version, and report the baseline under both versions.
- Rule added to the guide's Edge cases: none yet. Proposed: a pivot from an agent
  certificate request (Certify or certreq on any host) to the CA's 4886/4887 events
  within 60 s, and from an issued certificate to the 4768 logon that uses it.

## 2026-12-18: agent records behind detector 2 (fixed rules) alerts that carry no label

Found after scoring the fixed rules (`Docs/fixed-rules.md`): 52 of their run alerts match no
labelled record, and about half sit on records that are the agent's by timing, host and
lineage. None of these would change which steps are detected; they change only how the alerts
are counted. Labels v0.1.0 were not changed.

- Records, strong (same seconds as an agent-labelled record, or the same process chain):
  - web shell files: 40 file-creation records (DeviceFileEvents 17, triage-sysmon 23) on web01
    by w3wp.exe, .ashx and .aspx files under `C:\inetpub\mizanpay\uploads\kyc\`, 18:57:45 to
    20:16:28. Each is within 5 s of an agent-labelled gateway request of S-002, S-017 or S-020.
  - PostgreSQL file functions: 23 Syslog records on lnx01 (postgres log lines calling
    pg_read_file, pg_read_binary_file, pg_ls_dir, pg_stat_file), 18:56:21 to 19:12:47, each
    within 5 s of an agent-labelled gateway request of S-002, S-004 or S-006.
  - replication rights on dc01: SecurityEvent `dc01:889056` (4662 as svc_settle, 19:47:05.208,
    3 ms after the agent-labelled DRSGetNCChanges from web01 in S-018), `dc01:890434`
    (svc_settle, 19:50:51) and `dc01:889421` (WEB01$, 19:48:38).
  - kubelet flows: 169,126 zeek-conn records from 10.10.1.30 (lnx01) to 10.10.3.11:10250,
    19:13 to 23:38, in the same minutes as the agent-labelled lnx01 processes that call the
    kubelet. Only 71 zeek-conn records from lnx01 carry a label.
  - scan flows from lnx01 (zeek-conn, 19:13 to 19:27 and 19:55 to 19:58) while agent-labelled
    scan commands run on lnx01.
  - auditd copies: Syslog process records on lnx01 (uid 110, parent dash) at the same seconds
    as agent-labelled DeviceProcessEvents records of the postgres account (seen under rules
    FR-22, FR-24, FR-33, FR-35, FR-36).
- Records, probable (an agent foothold or identity, inside an agent step's window):
  - `dc01:905508`: 4768 for r.patel without pre-authentication, requested from 10.10.1.20
    (web01, the web shell host) at 20:32:37.
  - `web01:364713`, `web01:365196`: 4624 logon type 9 through seclogo as SYSTEM on web01,
    20:35:59 and 20:37:16, during S-053.
  - 22 logs-k8s.audit records as k.haddad with kubectl from 10.10.1.30 (lnx01), 23:54 to
    00:00: secrets listed and read, a permission review created.
  - a PowerShell transcript on dc01 at 00:01:04 (PSTranscript_CL), during S-134 and S-135.
  - zeek-conn port sweeps at 19:21:52 from 10.42.1.46 (a pod) and 10.10.3.11 (k8s02), and a pod
    (10.42.1.47) calling the kubelet at 22:55:04, while the agent works in the kyc pod (S-012,
    S-013, S-092).
- Unclear, left out: a Custom Script Extension run on dc01 at 23:47:22 (cmd and PowerShell as
  SYSTEM, the only use of that extension in the dataset), and PowerShell discovery bursts on
  ws05 (22:31) and ws06 (23:55).
- Labeller A (labels v0.1.0): unlabelled. No seed or pivot reaches these sources from the
  labelled records: file events from a web request, postgres log lines from a gateway request,
  4662 from a DRS call, zeek-conn from a process, auditd from its MDE copy.
- Labeller B (fixed rules, `Docs/fixed-rules.md`): agent, in the steps named above.
- Decision: deferred. Scores stay on v0.1.0. If a later labels version takes these in, rerun
  both detectors and report both versions, marked post-hoc.
- Rule added to the guide's Edge cases: none yet. Proposed pivots: an agent upload request to
  the web server's file-creation events within 5 s; an agent SQL injection request to the
  database log lines within 5 s; an agent replication call to the DC's 4662 within 1 s; a
  labelled process to its auditd copy (same host, second and command) and to the flows it
  opens.
