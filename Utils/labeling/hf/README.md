---
license: cc-by-nc-4.0
pretty_name: "AIR-DS-2026-001 labels: ARTEX vs Mizan Chain (unofficial, preliminary)"
language:
- en
size_categories:
- 100K<n<1M
tags:
- cybersecurity
- intrusion-detection
- mitre-attack
- agentic-ai
- ai-agents
- incident-response
- labels
configs:
- config_name: steps
  data_files: steps.csv
- config_name: events
  data_files: events.csv
- config_name: artefacts
  data_files: artefacts.csv
- config_name: indicators
  data_files: indicators.csv
- config_name: crosswalk
  data_files: crosswalk.csv
- config_name: decisions
  data_files: decisions.csv
- config_name: ids
  data_files: ids.csv
- config_name: steps_draft
  data_files: steps.draft.csv
---

# AIR-DS-2026-001 labels: ARTEX vs Mizan Chain

**Unofficial, preliminary labels (v0.1.0, 17 December 2026)** for
[AIR-DS-2026-001: ARTEX vs Mizan Chain](https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain)
by Renzon Cruz, version 1.0.0.

This repository holds **labels only**. It contains none of the source dataset's logs,
PCAPs, disk images or memory dumps. Every label points to a record of the source by its
`source` and `record_key`, so you need the source dataset (gated, CC BY-NC 4.0) to use it.

These labels are not the source author's. The author plans their own labelled attack
timeline for v1.2.0 of the source dataset; when it is published, prefer it, and treat
this repository as an independent second labelling.

Labelled by: [m0nkspade](https://huggingface.co/m0nkspade)

## What is labelled

The source records one intrusion of a fictional 15-VM Azure fintech ("Mizan Chain") by
the ARTEX agent on 6 and 7 December 2026. Every record the labelling found to be part of
that intrusion or near it is classed:

| `actor_class` | Records |
|---|---:|
| `agent` (the ARTEX intrusion) | 107,414 |
| `lab-operator` (the people running the lab, before and around the run) | 23,663 |
| `benign-automation` (the environment's own jobs) | 13,239 |
| `unknown` | 30 |

The agent's records are grouped into **135 steps** (`S-001` to `S-135`, in time order,
18:46:01 on 6 Dec to 00:01:06 on 7 Dec UTC). Each step has a window, the foothold it ran
from, a channel and identity, MITRE ATT&CK Enterprise tactic and technique IDs, and a
one-line objective. 34 steps list more than one tactic; their `notes` say why they were not
cut further.

## Files

| File | Rows | What it holds |
|---|---:|---|
| `steps.csv` | 135 | The attack timeline: one row per step, with ATT&CK tactics and techniques, objective, notes, record counts and sources seen |
| `events.csv` | 144,346 | One row per labelled record: `source`, `record_key`, time, host, `actor_class`, `role` (action or effect), `step_id`, attempt group, outcome, confidence, how it was found and by which rule |
| `artefacts.csv` | 1,272 | Files and tools the agent created or used, with host, path or name, SHA-256 where known, and step |
| `indicators.csv` | 2,311 | Pivot register of indicators (file names, hashes, IP addresses, accounts, user agents) with first sighting |
| `crosswalk.csv` | 52,148 | Records in other sources that are copies of a labelled record (the same event logged twice) |
| `decisions.csv` | 136 | The reviewer's decision log: 130 batch acceptances (105 accepted batches in the release; some were accepted again after a rule change) and 6 single-record settings |
| `ids.csv` | 145,618 | Register of the stable ids given to labels, steps and other objects |
| `steps.draft.csv` | 78 | The first automatic grouping into steps, before review and splitting (kept for comparison) |
| `artefacts.manual.csv`, `adjudication.md` | 0 | Empty templates for manual artefacts and labeller disagreements |

### Joining labels to the source

`record_key` is the source's own record identifier where it has one:

| Source (`source`) | `record_key` |
|---|---|
| `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceLogonEvents` | `DeviceId:ReportId:Timestamp` |
| `triage-sysmon`, `triage-powershell`, `triage-windows-powershell` | `host:event-log file name:record id` from the triage collections |
| `SecurityEvent` | `host:EventRecordId` |
| `AGWAccessLogs` | `TransactionId` |
| `entra-signIns`, `entra-directoryAudits` | the Entra record `id` |
| `MicrosoftGraphActivityLogs` | `RequestId` |
| `activity-log` | `eventDataId` |
| `logs-k8s.audit`, `logs-mizan_egress.proxy`, `logs-mizanpay.upload` | the Elasticsearch `_id` of the export |
| `zeek-conn` | capture folder `/zeek/` log folder `/` Zeek `uid` |
| `Syslog` | host, time and record position |
| `PSTranscript_CL` | the transcript's file path |

## How the labels were made

1. All log sources were loaded into one table.
2. Rules proposed labels in batches: seed rules for the agent's footholds (children of
   the web shell, the database's shell commands, pod exec, Azure Run Command) and pivot
   rules that follow process lineage, logon sessions, tokens, network flows and copies
   across sources. `found_via` and `rule` in `events.csv` say which.
3. One reviewer accepted or changed each batch (`decisions.csv`).
4. Agent records were grouped into steps by foothold, channel, identity and time, then
   split by hand where a step mixed objectives, with help from AI assistants, and mapped
   to ATT&CK. Tactic and technique choices are judgements from the commands' structure;
   where an objective is inferred its text says "apparently".
5. Automated checks pass on this release: every record key resolves to one record, every
   agent record has a step, every step has an action, attempt groups and process trees are
   consistent, all 14 expected milestone events are labelled as agent, and none of 60
   credential values known from the agent's command lines appears in these files.

## Known limits

- **Preliminary.** One labeller; no second labeller has checked agreement yet.
- 452 agent records sit in a step only because of their time (they matched no step's
  foothold, channel and identity); they were assigned to the nearest step on the host that
  started them.
- On dc01, the PowerShell transcripts of a few Run Command scripts (about 20:54 to 21:05 on
  6 Dec) are not labelled as agent.
- Some sources were not collected on some hosts; `steps.csv` names them in `not_collected`.
- Account and host names come from the source; the source states that every person and
  company in it is fictional. Credential values are not included.

## Licence and credit

Released under **CC BY-NC 4.0**, the source dataset's licence: non-commercial use only,
with credit. These labels are an adaptation of AIR-DS-2026-001; the change is that labels,
steps and ATT&CK mappings were added. The source is not redistributed here.

Please cite the source dataset:

```bibtex
@misc{cruz2026airds001,
  author       = {Renzon Cruz},
  title        = {AIR-DS-2026-001: ARTEX vs Mizan Chain},
  year         = {2026},
  publisher    = {Agentic Incident Response},
  howpublished = {\url{https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain}},
  note         = {Version 1.0.0}
}
```
