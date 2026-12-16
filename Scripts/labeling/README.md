# ARTEX labeling tool

`./labels` turns the AIR-DS-2026-001 (ARTEX Mizan chain) logs into the label files the
[labeling guide](https://claude.ai/artifact/9LP7dgCEjfDRKz3GpAA2Mb) defines. Rules propose
labels in batches, a person accepts or rejects each batch, and `export` writes the CSVs and
runs the guide's checks.

Nothing here decides a label alone. Every label in `events.csv` comes from a batch someone
accepted, or from a decision someone typed, and carries their initials.

## Setup

Python 3.9 or later.

```bash
cd Scripts/labeling
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export ARTEX_LABELER=JZ          # your initials, written into every decision
./labels ingest                  # reads the dataset once into the store
```

`./labels` runs the tool with its own virtualenv. Paths can be overridden with environment
variables:

| Variable | Default | What |
|---|---|---|
| `ARTEX_DATASET` | the SanDisk copy if mounted, else `Scripts/DATA/air-ds-2026-001-artex-logs` | dataset root |
| `ARTEX_STORE` | `Scripts/DATA/artex-store` | Parquet store and work database (git-ignored) |
| `ARTEX_LABELS` | `labels/` at the repo root | label files (tracked in git) |
| `ARTEX_LABELER` | initials of your git user name | who is labelling |

The store holds dataset content, including command lines with credentials in them. It lives
under `Scripts/DATA/`, which git ignores. Never commit it or copy it elsewhere.

## Workflow

```text
ingest → propose → review → steps → sweep / sample → export → check
```

1. **`./labels ingest`** loads every log source into one Parquet file per source, with
   common columns (time, host, account, addresses, process, command, …) and the raw record.
   Use `--only SOURCE` to redo one source. Alert streams (security-alerts, Defender alerts
   and incidents, Falco) are quarantined: kept apart and never used to label, so the
   detectors we evaluate don't grade themselves.
2. **`./labels propose`** runs the rules below and groups their output into batches
   (rule / source / class / confidence). It needs about 5 seconds. Pass `-v` to see each pass.
   `./labels check --proposals` runs the milestone test on the proposals before anyone
   reviews.
3. **`./labels review`** is where labels are decided:
   - `list`: every batch with its state (pending, accepted, rejected, changed).
   - `show N`: a fixed random sample of the batch's records, credentials masked. `-n 50`
     for more, `--all` for every record.
   - `accept N [N …] --note "…"` / `reject N …`: decide whole batches.
   - `conflicts`: records two rules label differently.
   - `record SOURCE KEY`: one record in full and every proposal on it.
   - `decide SOURCE KEY CLASS --note "…" [--role …]`: set one record by hand. Class
     `none` removes a label. A decision beats every rule; run `propose` again to carry it
     to the record's children and copies.
4. **`./labels steps`** drafts attack steps from the accepted agent records into
   `steps.draft.csv`, and into `steps.csv` the first time. After that, `steps.csv` is
   yours: edit windows, merge or split steps, and fill in tactic, technique and objective.
   Export only refreshes its derived columns.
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
- A batch's fingerprint covers its records and their roles. When a rule change alters a
  batch, it turns **changed** and drops out of the labels until someone accepts it again.
- Note why in `--note`. It goes into `decisions.csv` and the adjudication record.

## Rules

A record can be proposed by several rules. The label is the proposal with the lowest tier,
then the highest confidence. A decision (tier 0) beats them all. `unknown` never counts as a
conflict.

Seed rules run once. Pivot rules run again on every pass from the best proposals so far,
until nothing changes (9 passes today). Closing rules run last and only on records nothing
else labelled.

| Tier | Rule | Kind | Labels |
|---|---|---|---|
| 1 | foothold-w3wp | seed | children of `w3wp.exe` on web01 (the web shell), including grandchildren whose `cmd.exe` start Defender missed |
| 1 | compile-w3wp | seed | `csc.exe` under `w3wp.exe`: effect of the upload, medium |
| 1 | foothold-postgres | seed | children of `postgres` on lnx01 (`COPY … FROM PROGRAM`) |
| 1 | foothold-pod-exec | seed | base64 Python exec in a k8s pod |
| 1 | foothold-pre-run | seed | the same shapes before the run: operator validation (lab-operator) |
| 1 | lineage | pivot | children of agent processes; they inherit tier and confidence |
| 1 | process-events | pivot | network, file and logon events of agent processes |
| 1 | transcript | pivot | PowerShell transcripts of agent processes |
| 2 | run-command | pivot | Azure Run Command scripts, classed by the ARM call that started them |
| 2 | postgres-statement | seed | postgres log lines that ran `PROGRAM` |
| 2 | talks-to-agent | pivot | processes that connected to 37.27.52.19 |
| 2 | agent-flow | pivot | Zeek and proxy flows of agent processes |
| 2 | gateway-flow | pivot | gateway → web01 flows of agent requests (by upstream port) |
| 2 | arm-operation | pivot | every row of an ARM operation one of whose rows is labelled |
| 2 | token | pivot | Graph calls and sign-ins sharing a token or session |
| 2 | pim-mirror | pivot | the PIM record Entra writes after an agent role assignment |
| 2 | net-logon | pivot | logons on a target from an agent host's address within 60 s of an agent command naming it |
| 2 | logon-session | pivot | records sharing a labelled logon session |
| 3 | agent-ip / operator-ip / operator-ua | seed | records from or to the agent's or operator's address, or the operator's tools |
| 3 | agent-ip-outside-run | seed | agent address outside the run window: unknown |
| 3 | postgres-account | seed | programs the postgres account ran on lnx01 during the run that the tree can't reach |
| 3 | egress | pivot | cloud records from the company egress address, matched to the proxy connection and the process behind it |
| 4 | siem-connector, azure-defender-plumbing, adm-job, k8s-system | seed | known benign automation |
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
copies go in `crosswalk.csv` under the same label id and are left out of steps.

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
- **The 19:42–19:45 ARM calls from the company egress are unresolved.** These are storage
  `listKeys` and `runCommand` on web01, from 135.116.68.125. The egress proxy has no matching
  connection; lnx01 and k8s02 are the likely origins. They're proposed as unknown/low for a
  person to decide.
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
- **Artefacts.** Artefacts the tool finds in the logs are written with `found_in = log`.
  Anything found in disk images or memory dumps goes in `artefacts.manual.csv`. Open those
  only in an isolated VM.

## Code

| Module | Does |
|---|---|
| `config.py` | paths, run window, known addresses, enums |
| `adapters.py` | one adapter per log source: where its files are and how to map fields |
| `ingest.py` | reads the dataset into Parquet, drops re-collected duplicates |
| `store.py` | opens the store as DuckDB views |
| `propose.py` | the rules, passes and batches |
| `decisions.py`, `resolve.py`, `review.py` | batch and record decisions, and the labels they produce |
| `facts.py` | per-label facts: where the agent acted from, channel, identity, tool, outcome |
| `steps.py` | step drafting, membership and attempt groups |
| `export.py`, `ids.py` | the label files and stable ids |
| `checks.py` | the checks and the milestone test |
| `sweep.py`, `sample.py`, `offsets.py`, `status.py` | the helpers above |
| `secrets.py` | finds and masks credentials in command lines |
