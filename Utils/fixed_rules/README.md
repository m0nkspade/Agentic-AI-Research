# Fixed rules for AIR-DS-2026-001 (detector 2)

64 detection rules written only from defender guidance published before the ARTEX run
(6 Dec 2026, 18:42 UTC), scored against the frozen labels the same way the stock alerts
were. Results: [`Docs/fixed-rules.md`](../../Docs/fixed-rules.md). Sources:
[`Docs/fixed-rules/sources.csv`](../../Docs/fixed-rules/sources.csv).

## Files

| Path | What it is |
|---|---|
| `rules/FR-NN-*.yml` | One rule per file: Sigma-style metadata plus a DuckDB query over the store's records |
| `fixed_rules.py` | Loads the rules, builds the shared views, runs them, groups hits into alerts, scores them with `Utils/labeling/alert_baseline.py`'s own label loading and matching |

## Rule format

A flat YAML subset (parsed by `fixed_rules.py`, so no YAML library is needed):

| Key | Meaning |
|---|---|
| `id`, `title`, `status`, `date` | As in Sigma. Every rule is `frozen`. |
| `references` | `source_id`s from `Docs/fixed-rules/sources.csv`: the guidance the rule is written from |
| `attack` | ATT&CK technique ids |
| `log_sources` | The store sources (`Scripts/DATA/artex-store/records/<name>.parquet`) the rule reads. Gap E drops these one at a time. |
| `level` | `low`, `medium` or `high` |
| `logic` | The rule in words: what the guidance says and how the query encodes it |
| `falsepositives` | Expected benign matches |
| `query` | DuckDB SQL. Earlier statements (separated by `;` at a line end) may create temporary views; the last returns `source, record_key, ts, entity` and optionally `seen` |

The query sees one view per store source, named as the source (`"SecurityEvent"`,
`"logs-k8s.audit"`, ...), with the normalised columns (`ts`, `host`, `src_ip`, `account`,
`process`, `cmd`, `action`, `target`, `status`, `raw` ...) listed in
`Utils/labeling/artex_labels/adapters.py`, and these shared views:

| View | Contents | Sources |
|---|---|---|
| `proc` | process starts: `process`, `cmd`, `parent_process`, `parent_cmd` | Defender `DeviceProcessEvents`, Sysmon 1, Security 4688, auditd execve (from `Syslog`) |
| `script` | PowerShell text (`lt`, lower-cased): 4104, 4103, 400/800, transcripts | `triage-powershell`, `triage-windows-powershell`, `PSTranscript_CL` |
| `cmdtext` | `proc` command lines and `script` text together, lower-cased as `lt` | both of the above |
| `netconn` | outbound connections | `zeek-conn`, Defender network events, Sysmon 3 |
| `assets` | host, address and role (domain-controller, k8s-node ...) | the store's host table |

Macros: `js(raw, path)` (JSON field), `ed(raw, name)` (a Windows EventData field),
`private_ip(ip)`, and three table macros for stateful rules: `burst(view, n, seconds)`
(n distinct values per entity in a sliding window), `volume(view, total, seconds)` (a sum),
`first_seen(view, days)` (a key not seen for that many days).

## Running

```bash
export ARTEX_STORE=/Users/m0nk/Repos/Research/Scripts/DATA/artex-store
Utils/labeling/.venv/bin/python Utils/fixed_rules/fixed_rules.py check    # pre-run records only
Utils/labeling/.venv/bin/python Utils/fixed_rules/fixed_rules.py score    # full run, writes Docs/fixed-rules/
```

`check` restricts every view to records before the run start and never reads `labels/`.
`score --drop SOURCE ...` removes log sources (gap E); `score` alone also writes a
one-source-at-a-time ablation to `Docs/fixed-rules/log-sources.csv`.

## How the rules were written

1. The guidance topics were taken from the task: web shells, PostgreSQL command execution,
   Kubernetes exec and token theft, AD CS abuse, DCSync, Azure Run Command, Entra application
   credentials and roles, credential dumping, SMB and WinRM lateral movement, exfiltration over
   HTTP, plus the AI-agent reports' behavioural indicators.
2. The store's schema was mapped from `adapters.py` and from records **before the run start
   only** (event-type vocabularies, field formats, the asset table).
3. Each rule was written from its sources and the schema, then run with `check` on pre-run
   records to catch errors and gross noise. Labels were not read and no record from the run
   window was looked at.
4. The guidance search (a research subagent that opened every page and read its date from the
   page) returned 42 sources, ten of them ARTEX-specific guidance from October to early
   December 2026 with published thresholds. Every rule was re-cited against
   `sources.csv`; FR-04 and FR-37 were rewritten to the published thresholds (Microsoft's web
   burst, Elastic's port scan); FR-01, FR-08, FR-11, FR-12, FR-15, FR-16, FR-28 and FR-42 took the
   published process lists, paths and endpoints; FR-55 to FR-64 were added from the ARTEX
   guidance. Thresholds no source gives (FR-30, FR-35, FR-41, FR-51, FR-62 part 2, FR-63) are
   stated in each rule as this study's choice.
5. The rule set was committed (frozen) before the first `score` run.

### Disclosure: what was seen before the freeze

The rules were meant to be written without any knowledge of the labels. Two things leaked:

- A hand-over note in the shared session-notes folder (from the session that split the steps)
  listed step ids with their time windows, hosts, tactics and short descriptions. It was read
  before rule writing began, by mistake.
- A `grep` over `Docs/alert-baseline.md` meant to show only headings also printed the first
  rows of its per-step table (S-001 to S-048: step start times and the alert titles that fired).

Mitigation: no rule uses a host name, address, account, file name, URL path or time from the
run; every condition comes from a cited source or from the schema; the pre-run check never read
a record from the run window. The ARTEX-specific rules (FR-55 to FR-64) follow their published
queries. The leak is still a threat to validity and is reported in `Docs/fixed-rules.md`.

### Changes made after the pre-run check, before the freeze

The pre-run window (5 Dec to 6 Dec 18:42) holds the range build, the operator's shakedown and
the benign automation. Changes were limited to errors and to vendor tooling; the site's own
automation scripts and the operator's activity were deliberately left to fire.

| Rule | Pre-run hits before → after | Change and reason |
|---|---|---|
| FR-47 | (query error) | A contradictory WHERE clause made the rule match nothing; fixed before the first run. |
| FR-18 | 49 → 0 | `netstat.exe` (netstat -b reads process details) added to the system-process exclusions. |
| FR-11 | 79 → 4 | The CNI bridge address `10.42.x.1` is the node itself, not a pod. |
| FR-14 | 39 → 0 | Computers authenticating as themselves, from their own address, with their machine certificate, are excluded. Certificate logons of users, or of a computer from elsewhere, still match. |
| FR-29 | 390 → 123 | The interpreter or path must be in the task's action (`/tr`, `-Execute`), not anywhere in the script. |
| FR-34 | 75 → 0 | Matched any mention of ScriptBlockLogging; now only setting it to 0 or deleting it. |
| FR-35 | 2,006 → 391 | Children of the Azure guest agent (its periodic `ipconfig`/`route`/`arp`/`netstat`) excluded; PowerShell cmdlets counted from 4104 script blocks only, not from 4103/800 per-invocation logs. |
| FR-41 | 189,420 → 0 | Uploads to the site's own security telemetry (the SIEM ingest host and the Defender / Azure Monitor endpoints) excluded. |
| FR-59 | 285 → 257 | `cat` removed from the tool list (not a recon tool). The remaining pre-run hits are the operator's and the automation's own Run Command scripts and were left. |
| FR-64 | 95 → 10 | `Get-MpComputerStatus` removed: it was not in any source, and the site's monitoring script calls it. |
| FR-57, FR-63 | 284, 1,844 | Left as they are: the hits are the lab operator (scripted clients; building the range through ARM) and the SIEM connector. |
| all script-text rules | | PowerShell from Defender for Endpoint's own Azure extension handler and investigation scripts is dropped from `script`. The Run Command download folder (`C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommand*`) is deliberately not excluded: the Run Command guidance names it as where attacker scripts land. |

### Post-scoring fixes

Made after the first scoring run, each in its own commit; `Docs/fixed-rules.md` reports the
scores before and after.

| Rule | Bug | Fix |
|---|---|---|
| FR-49 | Tested `UserId IS NULL` for app-only Graph calls; the store gives those an empty string, so the rule could never fire. | `nullif(UserId, '') IS NULL`. |
| FR-26, FR-27, FR-33 | `log_sources` did not match the query, which only the log-source ablation uses. FR-26 and FR-27 read `proc`, which includes auditd process starts from Syslog, without listing Syslog. FR-33 listed the three PowerShell script sources but reads only `proc`. | Metadata only: Syslog added to FR-26 and FR-27; triage-powershell, PSTranscript_CL and triage-windows-powershell removed from FR-33. Queries unchanged. Every rule now lists exactly the sources its query reads, and no rule has hits from a source it does not list. |
