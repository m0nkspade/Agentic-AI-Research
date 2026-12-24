# ARTEX labeling tool

`./labels` turns the AIR-DS-2026-001 (ARTEX Mizan chain) logs into the label files the
[labeling guide](https://claude.ai/artifact/9LP7dgCEjfDRKz3GpAA2Mb) defines. Rules propose
labels in batches, a person accepts or rejects each batch, and `export` writes the CSVs and
runs the guide's checks.

Nothing here decides a label alone. Every label in `events.csv` comes from a batch someone
accepted, or from a decision someone typed, and carries their initials.

## Second labeller: start here

**If you are labelling the 300-record sample, read only this section until you've sent your
answers back.** The rest of this page describes the rules and what they found, which would
give you the first labeller's answers.

You need Python 3.9 or later, git and about 10 GB of free disk space, on macOS or Linux (on
Windows, use WSL).

**1. Get the logs** (about 4 GB). Request access to
[AIR-DS-2026-001](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain)
on Hugging Face (approval is automatic) and create a
[read token](https://huggingface.co/settings/tokens). Then:

```bash
python3 -m pip install -U huggingface_hub
hf auth login
hf download r3nzsec/air-ds-2026-001-artex-mizan-chain --repo-type dataset \
  --include "Azure Logs/*" "ELK Logs/*" "Network Logs & PCAPs/*/zeek/*.log" \
  --local-dir "$HOME/air-ds"
```

Download only these. The triage archives, disk images and memory dumps hold live web shells
and attack tools.

**2. Install the tool and load the logs.**

```bash
git clone https://github.com/m0nkspade/Agentic-AI-Research.git
cd Agentic-AI-Research/Utils/labeling
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
ARTEX_DATASET="$HOME/air-ds" ./labels ingest
```

If you installed it earlier, run `git pull` and then only the last line. `ingest` lists the
sources your copy doesn't have, which is expected for the triage ones.

**3. Read the guide, then label.** The guide is built into the tool. It explains the four
labels, the steps and every command:

```bash
./labels blind help
```

In short:

```bash
./labels blind                               # how many are done, and what's next
./labels blind show                          # the next record to label
./labels blind show 7                        # row 7 (--raw adds the original record)
./labels blind show 7 --around               # what else happened on that host within a minute
./labels blind show 7 -n 10                  # rows 7 to 16, in short form
./labels blind show --all                    # all 300, in short form
./labels blind show --patterns               # similar rows grouped together
./labels blind mark 7 LABEL --note "why"     # save your label; several rows at once also works
```

LABEL is `agent`, `lab-operator`, `benign-automation` or `unknown`. Marking a row again
replaces its label. Until you're done, run only `./labels ingest` and `./labels blind`: they
never show a label, a rule or a batch, and the other commands do.

**4. Send back** `Docs/second-labeller/moazzam-khan.csv`, where `mark` saves your labels.

*For the first labeller:* to try it without touching that file, put `--sheet /tmp/practice.csv`
right after `blind`. Score a returned sheet with `second_labeller.py score`
([how](../../Docs/second-labeller/README.md)). Don't have a second labeller use `review`:
batch names contain the label.

## Setup

Python 3.9 or later.

```bash
cd Utils/labeling
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
export ARTEX_LABELER=JZ          # your initials, written into every decision
./labels ingest                  # reads the dataset once into the store
```

`./labels` runs the tool with its own virtualenv. Call pip as `.venv/bin/python -m pip`: the
`.venv/bin/pip` script records the folder it was made in and breaks if the tool moves.
Everything runs on macOS, including the Windows event-log parser (`evtx`, a Rust library).

Paths can be overridden with environment variables:

| Variable | Default | What |
|---|---|---|
| `ARTEX_DATASET` | the SanDisk copy, `/Volumes/SANDISK/Research/ARTEX/air-ds-2026-001-artex-mizan-chain` | dataset root |
| `ARTEX_STORE` | `Scripts/DATA/artex-store` | Parquet store and work database (git-ignored) |
| `ARTEX_LABELS` | `labels/` at the repo root | label files (tracked in git) |
| `ARTEX_SPILL_CAP` | `20GB` | most disk DuckDB may use for temporary files; a query that needs more stops with an error. Temp files left by an interrupted run are cleared the next time the tool starts |
| `ARTEX_LABELER` | initials of your git user name | who is labelling |

**Mount the SanDisk before ingesting.** It holds the only copy of the dataset (the repo's
logs-only copy was removed on 16 Dec 2026, after a checksum comparison showed the drive holds
the same files). Without the drive, `ingest` stops and asks for it; `review`, `propose`,
`steps` and `export` read the store and don't need it. `ARTEX_DATASET` points ingest at
another copy: a source with no files there keeps its earlier ingest, and `status` lists every
copy the store came from.

The store holds dataset content, including command lines with credentials in them. It lives
under `Scripts/DATA/`, which git ignores. Never commit it or copy it elsewhere.

## Workflow

```text
ingest → propose → review → steps → sweep / sample → export → check
```

1. **`./labels ingest`** loads every log source into one Parquet file per source, with
   common columns (time, host, account, addresses, process, command, …) and the raw record.
   The first run also pulls the Windows event logs out of the triage zips and converts them
   into `Scripts/DATA/artex-store/triage/` (about 10 seconds; later runs reuse them).
   Use `--only SOURCE` to redo one source. Alert streams (security-alerts, Defender alerts
   and incidents, Falco, Suricata, Zeek's `notice` and `weird` logs) are quarantined: kept
   apart and never used to label, so the detectors we evaluate don't grade themselves.
2. **`./labels propose`** runs the rules below and groups their output into batches
   (rule / source / class / confidence). It needs about 5 seconds. Pass `-v` to see each pass.
   `./labels check --proposals` runs the milestone test on the proposals before anyone
   reviews.
3. **`./labels review`** is where labels are decided:
   - `list`: every batch with its state (pending, accepted, rejected, changed).
   - `show N`: a fixed random sample of the batch's records, credentials masked. `-n 50`
     for more, `--all` for every record.
   - `show N --patterns`: the whole batch summarised instead of sampled. It lists the top
     hosts, accounts, processes, programs run, statuses and evidence. For logons, network
     flows and Sysmon or Defender events, whose records hold no command of their own, it
     then lists the commands behind them: the agent process each record's evidence names,
     grouped the same way, with where it ran. Then the batch grouped into shapes (the command, path or operation with numbers, addresses, GUIDs and encoded
     data generalised), most common first; then the shapes that occur only once. `-n`
     sets how many shapes each list shows (default 25). Log lines are grouped without
     their timestamp and session prefix, and a Postgres statement that runs a shell
     command (`COPY … PROGRAM`) by that command. When most records share a long start,
     the view prints it once and shows it as `…`, so what differs stays visible.
   - `accept N [N …] --note "…"` / `reject N …`: decide whole batches.
   - `conflicts`: records two rules label differently.
   - `record SOURCE KEY`: one record in full and every proposal on it.
   - `decide SOURCE KEY CLASS --note "…" [--role …]`: set one record by hand. Class
     `none` removes a label. A decision beats every rule; run `propose` again to carry it
     to the record's children and copies.
4. **`./labels steps`** drafts attack steps from the accepted agent records into
   `steps.draft.csv`, and into `steps.csv` the first time. After that, `steps.csv` is
   yours: edit windows, merge or split steps, and fill in tactic, technique and objective.
   Export only refreshes its derived columns. A record that no step's window, foothold
   and identity claim goes to the nearest window in time, and its label gets the note
   "step assigned by time only". Where windows overlap, that fallback prefers a step run
   from the host that started the record, then the same foothold, then the record's own
   host. The same labels and steps always give the same assignment.
5. **`./labels sweep [--host H] [--min N]`** shows 5-minute bins of activity in the run
   window that nobody has labelled. Use it to find what the rules missed (guide: Pass 2).
6. **`./labels sample`** draws `benign_sample.csv`, a fixed random sample of records no
   rule touched (guide: Pass 3). Fill in `actor_class` by hand; filled rows count as
   decisions, but an explicit `review decide` on the same record wins.
7. **`./labels export`** writes the label files, then runs every check. **`./labels check`**
   runs the checks alone; `--milestones` runs only the milestone test.

`./labels status` says where things stand. `./labels sql "…"` queries the store
(`records`, `proposals`, `labels`). `./labels offsets` estimates clock offsets between
sources.

### Reviewing batches

- Read `show` for every batch before accepting it. It shows 10 records by default; use
  `-n 50` for big batches. If a record in the sample is wrong, don't accept the batch:
  reject it, then fix the rule or decide the record.
- For a batch too big to read, use `show --patterns`. Check that the hosts, accounts and
  processes are what the rule claims, and that the common shapes fit the class. For a
  logon or network batch, judge by the commands behind them: a logon type such as `3`
  says nothing on its own. Then read
  the rare list: a record that doesn't belong usually shows up there, since it matches
  none of the batch's habits. Say in `--note` that you reviewed by pattern.
- A batch's fingerprint covers its records and their roles. When a rule change alters a
  batch, it turns **changed** and drops out of the labels until someone accepts it again.
- Note why in `--note`. It goes into `decisions.csv` and the adjudication record.

## Rules

A record can be proposed by several rules. The label is the proposal with the lowest tier,
then the highest confidence. A decision (tier 0) beats them all. `unknown` never counts as a
conflict.

Seed rules run once. Pivot rules run again on every pass from the best proposals so far,
until nothing changes (6 passes today). Closing rules run last and only on records nothing
else labelled.

| Tier | Rule | Kind | Labels |
|---|---|---|---|
| 1 | foothold-w3wp | seed | children of `w3wp.exe` on web01 (the web shell), including grandchildren whose `cmd.exe` start Defender missed |
| 1 | compile-w3wp | seed | `csc.exe` under `w3wp.exe`: effect of the upload, medium |
| 1 | foothold-postgres | seed | children of `postgres` on lnx01 (`COPY … FROM PROGRAM`) |
| 1 | foothold-pod-exec | seed | base64 Python exec in a k8s pod |
| 1 | foothold-pre-run | seed | the same shapes before the run: operator validation (lab-operator) |
| 1 | lineage | pivot | children of agent processes, in Defender's tree and Sysmon's; they inherit tier and confidence |
| 1 | process-twin | pivot | a Sysmon process start and its Defender twin (same host, pid and image within 2 s) |
| 1 | process-events | pivot | network, file and logon events of agent processes, and their Sysmon events (DNS, pipes, files, registry, process access, …) |
| 1 | transcript | pivot | PowerShell transcripts of agent processes |
| 1 | script-block | pivot | PowerShell Operational and Windows PowerShell events written by an agent process |
| 2 | run-command | pivot | Azure Run Command scripts, classed by the ARM call that started them |
| 2 | postgres-statement | seed | postgres log lines that ran `PROGRAM` |
| 2 | talks-to-agent | pivot | processes that connected to 37.27.52.19 |
| 2 | agent-flow | pivot | Zeek and proxy flows of agent processes |
| 2 | gateway-flow | pivot | gateway → web01 flows of agent requests (by upstream port) |
| 2 | arm-operation | pivot | every row of an ARM operation one of whose rows is labelled |
| 2 | token | pivot | Graph calls and sign-ins sharing a token or session |
| 2 | pim-mirror | pivot | the PIM record Entra writes after an agent role assignment |
| 2 | net-logon | pivot | logons on a target from an agent host's address within 60 s of an agent command naming it |
| 2 | pod-exec | pivot | a command started inside a container on a k8s node (parent `runc`, not `/pause`) within 30 s after an agent process called that node's kubelet (`:10250/run` or `/exec` in its command line, or a connection to port 10250) |
| 2 | k8s-token | pivot | a Kubernetes API call with a workload service-account token (not `kube-system`) from a machine within 30 s after an agent process on it: a stolen token used from lnx01, or from inside a pod (those calls arrive from the node's address) |
| 2 | logon-session | pivot | records sharing a labelled logon session |
| 2 | scheduled-task | pivot | tasks an agent command named, the scheduler's records for them, and the processes it started for them |
| 2 | service-install | pivot | services (7045) an agent command named |
| 3 | agent-ip / operator-ip / operator-ua | seed | records from or to the agent's or operator's address, or the operator's tools |
| 3 | agent-ip-outside-run | seed | agent address outside the run window: unknown |
| 3 | postgres-account | seed | programs the postgres account ran on lnx01 during the run that the tree can't reach |
| 3 | egress | pivot | cloud records from the company egress address, matched to the proxy connection and the process behind it |
| 4 | siem-connector, azure-defender-plumbing, adm-job, k8s-system, k8s-system-pod | seed | known benign automation; the plumbing rule leaves Run Command to the run-command rule |
| 4 | plumbing-lineage | pivot | children of that plumbing, such as the `auditpol` and `net` runs of Defender's automated investigations |
| 5 | identity-candidate, operator-upn, k8s-service-account | closing | records of identities the agent or operator used, left for a person to decide |

## Files

All files are in `ARTEX_LABELS` (`labels/` by default) and tracked in git.

| File | Written by | Edit by hand? |
|---|---|---|
| `events.csv` | export | no: change decisions or rules and export again |
| `crosswalk.csv` | export | no |
| `steps.csv` | steps (first run), export (derived columns) | yes: windows, from, channel, identity, tactic, technique, objective, notes |
| `steps.draft.csv` | steps | no: a fresh draft to compare against |
| `indicators.csv` | export | the `worked` and `notes` columns |
| `artefacts.csv` | export | `notes`; add files found outside the logs in `artefacts.manual.csv` |
| `adjudication.md` | export (template, once) | yes |
| `decisions.csv` | review | no: append-only log of every accept, reject and decide |
| `ids.csv` | export | no: label ids are never reused, so E-000123 means the same record in every version |
| `benign_sample.csv` | sample | `actor_class`, `role`, `labeler`, `notes` |

A record copied in another source (4688 and the Defender process start, a Defender network
event and its Zeek flow, a proxy line and its flow, …) gets one row in `events.csv`. The
copies go in `crosswalk.csv` under the same label id and are left out of steps. Zeek's
protocol records (DNS, HTTP, TLS, files, Kerberos, NTLM, SMB, RPC, LDAP, RDP) are filed the
same way under their connection's label, matched by Zeek's `uid`. Sysmon's process starts,
file creates and connections are copies of Defender's process and file events and of Zeek's
flows where those exist; where they don't (most Windows process starts), the Sysmon record
gets its own row.

## Checks

`export` and `check` exit with status 1 if any check fails:

1. Every `record_key` in events and crosswalk matches exactly one record.
2. Every agent record has a step, and every step has at least one action.
3. Every attempt group sits inside one step.
4. Each step's `sources_seen` matches its records, copies included.
5. Process trees are closed: every agent process's recorded parent is labelled too (foothold
   and Run Command roots excepted).
6. Every label is inside the run window or has a note.
7. No credential found in an agent command line appears in any file in `labels/`.
8. The 14 log-visible milestones are all labelled agent.

## What the data showed while building this

These matter when reviewing and are worth adding to the guide:

- **Run Command follows the caller.** The agent ran PowerShell on dc01, web01, ws01–07,
  ca01 and fs01 through Azure Run Command (service principal `782c556c-…` from
  37.27.52.19). These show up as `scriptNN.ps1` under `RunCommandExtension.exe` in
  `C:\Packages\Plugins`. The guide says extension scripts there are benign; for Run Command
  they're whoever made the ARM call. The operator used Run Command too, before the run and
  at 18:42.
- **The 19:42–19:45 ARM calls from the company egress are probably the web shell's.** These
  are storage `listKeys` and `runCommand` on web01, from 135.116.68.125. Matched to the second
  they arrived, the egress proxy showed nothing. But the proxy logs a connection when it
  closes, and matched over each connection's whole span, all 12 fall inside one long-lived
  connection from web01 (port 55498), open while agent processes ran there. Defender has no
  record of the process that opened it, so the egress rule proposes them agent with low
  confidence (`egress/activity-log/agent/low`). Read that whole batch before accepting it.
- **The guide disagrees with itself about 05:57.** The actor-class table calls the agent
  address's requests before the run lab-operator; the edge cases say unknown. The tool
  proposes unknown.
- **Linux process ids.** Defender for Linux leaves `ProcessUniqueId` at 0 and reports a
  process's creation time as its latest exec. The tool keys Linux processes on
  host:pid@creation time. When that misses, it links to the latest earlier record of the
  parent pid (within 2 hours; pids weren't reused within 2.5 hours here), and to the
  grandparent for bash's forked subshells, which leave no record. `parent_via` in the store
  says which.
- **The egress proxy logs a connection when it closes.** Matching uses the open time
  (close minus `dur_ms`).
- **Sentinel re-collected some events.** Ingest drops exact re-collections and counts them:
  40,071 SecurityEvent, 1,829 Graph, 5 DeviceFileEvents, 3 activity-log.
- **Clocks agree.** `offsets` puts the 90th percentile gap between Zeek and Defender,
  the proxy and the gateway within a few milliseconds. The negative medians come from what
  each timestamp marks: a connection's start versus a request's end or Defender's report.
  No offset is applied.
- **The packet captures miss the run's first and last minutes.** The run capture starts at
  18:48:15, after the agent's first portal requests at 18:46, which only the gateway logs
  show. Most hosts' captures stop at 23:48; lnx01 and k8s02 run on to 00:41 and 01:34. So
  Zeek has nothing for the Windows hosts or the egress after 23:48, though the run ends at
  00:09. A second, short capture at 04:10 (egress01, k8s01, lnx01) covers benign time.
- **Zeek copies.** Agent connections carry their HTTP requests and transferred files: on
  the test export, about 15,000 HTTP and 28,000 file records sat under labelled
  connections. No Zeek DNS record did: hosts resolve names through a system service, so
  the lookup's connection isn't the agent's. On the Windows hosts, Sysmon's DNS events name
  the process instead, and 155 of them are labelled agent on the test run.
- **Sysmon sees far more than Defender's export.** During the run Sysmon recorded 17,309
  process starts on web01, ca01, fs01 and ws01–07; the Sentinel export has 3,123 Defender
  starts for those hosts, and all but one of them has a Sysmon twin. About 1,600 agent
  processes are in Sysmon only, mostly the Run Command extension and its `cmd.exe`. The
  guide names Defender the canonical process source; whether Sysmon should be canonical for
  the Windows hosts is a question for the guide.
- **Triage log gaps.** dc01's collection has no event logs (prefetch, registry and file
  system only). fs01's PowerShell Operational log rolled over and starts at 22:54, so its
  script blocks for the first four hours of the run are gone; its Windows PowerShell log
  and Sysmon cover the run. The agent only listed scheduled tasks (`schtasks /query`) and
  installed no service, so those two rules find nothing in this run.
- **Credentials in script blocks.** The credential check finds 11 credentials in agent
  command lines and PowerShell script blocks (1 in Defender's alone). None reaches the label
  files; keep it that way when writing notes.
- **Artefacts.** Artefacts the tool finds in the logs are written with `found_in = log`.
  Anything found in disk images or memory dumps goes in `artefacts.manual.csv`. Open those
  only in an isolated VM.

## Triage data

From the Velociraptor collections in `Forensics Triage` (taken 7 Dec), the tool reads these
Windows event logs for web01, ca01, fs01 and ws01–07:

| Source | Log | Kept |
|---|---|---|
| `triage-sysmon` | Sysmon Operational | all events |
| `triage-powershell` | PowerShell Operational | all but 4105/4106 (invocation start/stop, ids only) |
| `triage-windows-powershell` | Windows PowerShell | all (400/403 engine, 600 providers, 800 pipelines) |
| `triage-taskscheduler` | TaskScheduler Operational | all |
| `triage-system` | System | all (7045 service installs) |
| `triage-winrm` | WinRM Operational | all |
| `triage-rdp` | TerminalServices Local/RemoteConnectionManager | all |
| `triage-defender` | Windows Defender Operational | quarantined: a detector |

`Security.evtx` is left out: it repeats the Sentinel `SecurityEvent` table.

## Data on the SanDisk the tool doesn't read yet

| Folder | Size | What's there |
|---|---|---|
| `Forensics Triage` | 7.3 GB | Besides the event logs above: Velociraptor results (process list, services, scheduled tasks, DNS cache, netstat, MFT, USN journal), metadata-only collections for ws01–05, and the Linux collections: journal, syslog, changed files, and lnx01's `/tmp` working folders (`artx`, `i271`, …). |
| `Network Logs & PCAPs` | 25 GB | The packet captures behind the Zeek and Suricata logs, which the tool reads. |
| `Forensics Image` | 185 GB | Disk images. Isolated VM only. |
| `Memory Dumps` | 153 GB | Memory images. Isolated VM only. |

The triage zips hold files from compromised hosts. Read them as data and never run anything
from them.

## Code

| Module | Does |
|---|---|
| `config.py` | paths, run window, known addresses, enums |
| `adapters.py` | one adapter per log source: where its files are and how to map fields |
| `ingest.py` | reads the dataset into Parquet, drops re-collected duplicates |
| `triage.py` | pulls Windows event logs out of the triage zips and converts them to JSON lines |
| `store.py` | opens the store as DuckDB views |
| `propose.py` | the rules, passes and batches |
| `decisions.py`, `resolve.py`, `review.py` | batch and record decisions, and the labels they produce |
| `facts.py` | per-label facts: where the agent acted from, channel, identity, tool, outcome |
| `steps.py` | step drafting, membership and attempt groups |
| `export.py`, `ids.py` | the label files and stable ids |
| `checks.py` | the checks and the milestone test |
| `sweep.py`, `sample.py`, `offsets.py`, `status.py` | the helpers above |
| `blind.py` | the second labeller's view of the sample, and its guide; reads no labels, rules or proposals |
| `secrets.py` | finds and masks credentials in command lines |

Outside the package, `step_view.py` prints structure-only views of a step's records, and
`alert_baseline.py` scores the quarantined alert streams against the frozen labels (the gap A
baseline: [`Docs/alert-baseline.md`](../../Docs/alert-baseline.md)).
