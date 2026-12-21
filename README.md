# Agentic AI Research

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25465799.svg)](https://doi.org/10.5281/zenodo.25465799)

Research on detecting cyber-attacks run by LLM agents, such as ARTEX, rather than by people or scripts.

**Main question:** how, and under what conditions, can defenders tell agent-driven intrusions and probes apart from other activity and respond to them, and how well do those methods hold up as attacking agents change?

## Status (20 Dec 2026)

| Work | State |
|---|---|
| Survey of datasets, research questions and gaps | Done, 10 Dec 2026 ([the gaps doc](Docs/Agentic-attack-detection-datasets-questions-gaps.docx)) |
| Public datasets | 11 downloaded (not in git), all on the external SanDisk: ten public sets, about 15.5 GB, plus AIR-DS-2026-001 |
| Labeling AIR-DS-2026-001 (ARTEX vs Mizan Chain) | Labels v0.1 done: 144,346 records, 107,414 of them the agent's, in 135 steps ([`labels/`](labels/), [Hugging Face](https://huggingface.co/datasets/m0nkspade/air-ds-2026-001-labels)); archived on Zenodo as v0.1.0 ([DOI](https://doi.org/10.5281/zenodo.25465799)) |
| Second labeller | Blind sample of 300 records out for rating; agreement (Cohen's kappa) pending ([`Docs/second-labeller/`](Docs/second-labeller/)) |
| Gap A baseline: stock alerts | Scored 17 Dec 2026: vendor alerts reach 49 of 135 steps (36%), all alerts 74 (55%) ([results](Docs/alert-baseline.md)) |
| Detector 2: fixed rules from pre-run guidance | Scored 18 Dec 2026: 64 rules reach 125 of 135 steps (93%), 104 (77%) at medium or high ([results](Docs/fixed-rules.md)) |
| Azure cyber range | Provisioning script written ([`range.sh`](Scripts/range/azure/range.sh)) |

## Repository layout

| Path | What it is |
|---|---|
| [`Docs/Agentic-attack-detection-datasets-questions-gaps.docx`](Docs/Agentic-attack-detection-datasets-questions-gaps.docx) | **Start here.** Public datasets rated for fit, the research questions, gaps A–G, and conference targets. |
| [`Docs/Sources/2605.21956v1.pdf`](Docs/Sources/2605.21956v1.pdf) | arXiv 2605.21956, *Detecting Offensive Cyber Agents: A Detection in Depth Approach* (May 2026) |
| [`Docs/Sources/Cyber_Security_in_the_Age_of_Attack_Agents_A_Timel.pdf`](Docs/Sources/Cyber_Security_in_the_Age_of_Attack_Agents_A_Timel.pdf) | *Cyber Security in the Age of Attack Agents: A Timeline and Analysis of Agentic Offensive Frameworks, 2024 to 2026* (Dec 2026) |
| [`Docs/alert-baseline.md`](Docs/alert-baseline.md) | Gap A baseline: the dataset's own alerts scored against the labels, per step and tactic; tables in [`Docs/alert-baseline/`](Docs/alert-baseline/) |
| [`Docs/fixed-rules.md`](Docs/fixed-rules.md) | Detector 2: rules written from guidance published before the run, scored the same way; sources and tables in [`Docs/fixed-rules/`](Docs/fixed-rules/), rules and engine in [`Utils/fixed_rules/`](Utils/fixed_rules/) |
| [`Utils/labeling/`](Utils/labeling/) | `./labels`, the tool that proposes, reviews and exports labels for AIR-DS-2026-001 ([its README](Utils/labeling/README.md)) |
| [`Scripts/range/azure/`](Scripts/range/azure/) | `range.sh` plus per-VM setup files for the Azure cyber range |
| `Scripts/range/azure.zip` | Zipped copy of `Scripts/range/azure/` |
| [`LICENSE`](LICENSE), [`LICENSES/`](LICENSES/) | MIT licence for the code, and the full texts of all three licences used here (see [Licence](#licence)) |
| `Scripts/DATA/` | The labeling tool's store (`artex-store/`) and the datasets' README. Git-ignored, so local disk only. The datasets themselves are on the SanDisk. |

## The gap

As of December 2026 there is exactly one public dataset of a real ARTEX intrusion of an enterprise, AIR-DS-2026-001. It is a single run, unlabeled, and licensed for non-commercial use only. The only labeled ARTEX data is the ARTEX Agentic Web Attack Dataset (Zenodo, 10 Dec 2026): two short ARTEX sessions against one toy app (OWASP Juice Shop), alongside benign, scanner and human sessions. The largest labeled agent-traffic set is ANT, but only 416 of its 3,114 episodes are cyber misuse, across three tasks, one of them against Juice Shop. No public ARTEX data covers WordPress or other PHP targets: arXiv 2611.07611 ran ARTEX against CVE-Bench, which includes WordPress and PHP apps, but has not released its runs and will withhold the transcripts and command logs. The classic intrusion benchmarks (CIC-IDS2018, OpTC, LANL, AIT, BOTSv3) contain only human or scripted attackers.

What is missing is a corpus of agent-driven intrusions that is labeled, repeated across many runs and targets, and paired with human, scripted and benign-agent runs on the same environment. Building that corpus is the first planned contribution.

## Research questions

The thesis is built on three of the sub-questions in the gaps doc:

1. **Corpus.** How should a benchmark for agentic-intrusion detection be built (attacker mix, labels, metrics, how often it is regenerated) so that results stay valid as models improve?
2. **Signals.** Which behavioural features in network, host and identity telemetry best separate agent-driven intrusions from human and scripted ones? Examples: timing regularity, error-and-retry loops, how often the attacker switches tools, how broadly it enumerates. And do those features hold across LLM backends?
3. **Hostile vs sanctioned.** Which identity, provenance and behaviour signals separate hostile agents from sanctioned automation and coding agents on the same network?

## Research gaps

The industry write-ups on ARTEX agree that behaviour beats signatures. None of them reports detection or false-positive rates, and none can say which tool or model drove an attack.

| | Gap | First paper by |
|---|---|---|
| A | Behavioural agent detectors have no measured accuracy | Apr 2027 (RAID) |
| B | Attribution: which framework or model drove an intrusion, given forks and model swaps | Apr–May 2027 |
| C | Intent hidden when an operation is split into steps that each look benign | Aug 2027 (NDSS) |
| D | Misdirecting attacking agents with fake tool output, decoy credentials and tarpits | Apr 2027 |
| E | Which log sources a mid-size SOC needs, and how missing logs change recall | May 2027 (ACSAC) |
| F | Malicious LLM-API traffic in egress, told apart from sanctioned AI use | Aug 2027 |
| G | Stale or hijacked agent identities | Later; needs an industry partner |

Gaps A and E come first: they answer what a SOC buyer asks (does it work, and which logs do I need?). The deadlines are estimates (RAID about 16 Apr 2027, ACSAC about 26 May 2027), so check each call for papers when it is published.

## Datasets

All of these are on the external SanDisk drive, under `/Volumes/SANDISK/Research/ARTEX/`. Fit is rated for detecting agentic attackers. **NC** marks a non-commercial licence, which matters for industry work.

| Dataset | Fit | Licence | Local size |
|---|---|---|---|
| AIR-DS-2026-001, ARTEX vs Mizan Chain | High: the only ARTEX intrusion of an enterprise | CC BY-NC 4.0 (**NC**), gated | none (on the SanDisk: 3.2 GB of logs, 401 GB in all) |
| ARTEX Agentic Web Attack Dataset v1: 2 ARTEX, 3 scanner, 2 human and 20 benign sessions against Juice Shop | High: the only labeled ARTEX traffic, but two short sessions on one toy app | CC BY 4.0 | none (on the SanDisk: 445 MB, unzipped) |
| Honey for the Agent (DTU): LLMs as SSH operators | High for shell fingerprinting | CC BY 4.0 | 150 MB |
| AutoPenBench | High, as a data generator | MIT | 2 MB |
| CVE-Bench | High, as a data generator | Apache-2.0 | 273 MB |
| Cybench | Medium: CTF, not enterprise | Apache-2.0 | 2.9 GB |
| SecRespond | Medium: response, not detection | CC BY-NC-SA 4.0 (**NC**) | 9.4 GB |
| Splunk BOTSv3 | Medium: cloud and identity variety | CC0 | 320 MB |
| OTRF Security-Datasets | Medium: per-technique contrast | MIT | 1.1 GB |
| Bear Builds Honeynet | Medium: AI-tool probing in the wild | CC BY 4.0 | 1.3 GB |
| CTU-HONEY-LLM-2 | Low: deception side | CC BY 4.0 | 6 MB |

AIR-DS-2026-001 lives on the SanDisk external drive (`/Volumes/SANDISK/Research/ARTEX/`): the logs plus the PCAPs, disk images and memory dumps, about 401 GB. The repo's logs-only copy was removed on 16 Dec 2026 after a checksum comparison against the drive. The local copies of the nine other datasets were removed on 17 Dec 2026 after the same comparison. The ARTEX web-attack set was downloaded straight to the drive on 16 Dec 2026, and all 390 of its files pass its shipped checksums. ANT, OpTC, AIT, LANL and CSE-CIC-IDS2018 are not downloaded yet. `Scripts/DATA/README.md` lists each dataset's source and licence, the checks run on each download, and why the others were skipped.

## Labeling AIR-DS-2026-001

AIR-DS-2026-001 records one ARTEX intrusion of a 15-VM Azure fintech, run on 6–7 Dec 2026. Version 1.0.0 has no labels. Its author plans to add the agent's transcript in v1.1.0 and a labeled timeline in v1.2.0.

- **Guide:** [Labeling guide: ARTEX Mizan chain dataset](https://claude.ai/artifact/9LP7dgCEjfDRKz3GpAA2Mb) (a private Claude doc). It covers the label schema (steps, events, artefacts), the workflow, tie-break rules, quality checks and the CSV output.
- **Evaluation:** the labels will score four detectors, from cheapest to most ambitious:
  1. the stock alerts already in the export;
  2. fixed rules written only from defender guidance published before the run (candidates include Microsoft, Vectra, Unit 42, Google GTIG and Mandiant, CISA and NCSC);
  3. a behavioural detector, which has to beat those rules;
  4. a defender agent.

  Labels are frozen before any detector output is looked at.
- **Tool (planned):** a normaliser that loads every log source into one table, a rule engine that proposes labels from the guide's rules, and a review queue for accepting them in batches.
- **Safety:** disk images, memory dumps and triage zips contain live web shells and attack tools. Open them only in an isolated analysis VM. Never copy passwords, tokens or other secrets from the dataset into labels or into this repo.

## Azure cyber range

[`range.sh`](Scripts/range/azure/range.sh) builds a small enterprise range in Azure for generating the corpus. Each scenario runs four attacker classes against it: ARTEX and other agent frameworks, human red-teamers, scripted tools, and sanctioned benign agents. `up` and `down` act on the same set of resources, so every experiment starts from an identical state.

What `up` creates, in one resource group (default `rg-agentic-range`, region `eastus`):

| Resource | Role |
|---|---|
| `dc01` | Windows Server 2022: AD DS forest `range.lab`, DNS, Sysmon |
| `webapp01` | Ubuntu 22.04: OWASP Juice Shop on :3000 |
| `db01` | Ubuntu 22.04: PostgreSQL with a seeded `orders` table |
| `sensor01` | Ubuntu 22.04: Zeek and Suricata; all east-west traffic is routed through it |
| `attacker01` | Ubuntu 22.04: nmap, hydra, sqlmap, gobuster, for scripted-tool runs |
| `aksgen01` | AKS, 2 nodes (skip with `--no-k8s`) |
| `keycloak01` | Keycloak 26 (only with `--with-keycloak`) |
| Network and storage | VNet `10.30.0.0/16` with five subnets, one NSG, a VNet flow log, and a storage account for telemetry uploads |

webapp01, db01, attacker01 and keycloak01 log every `execve` with auditd.

```bash
az login
cd Scripts/range/azure
./range.sh up -a 203.0.113.7/32   # replace with the attacker's addresses
./range.sh status
./range.sh down                   # destroys everything; do this after each experiment
```

Other options: `-g` resource group, `-l` region, `-s` subscription, `-k` SSH public key, `--vm-size`, `--no-k8s`, `--with-keycloak`. Run `./range.sh -h` for the full list.

**Before you run it:**

- By default the service ports (22, 3389, 3000, 8080 and 5432) are open to the whole internet, and Juice Shop is deliberately vulnerable. Always pass `-a` with the attacker's addresses. db01's database login uses a fixed password set in its setup file, and 5432 is one of the open ports.
- The range costs money while it is up (five VMs plus a two-node AKS cluster). Run `down` after each experiment.
- `up` writes generated admin passwords to `Scripts/range/azure/hosts/`, which is git-ignored; `down` deletes them.
- sensor01 has one network card, so Zeek and Suricata can see each forwarded packet twice. Deduplicate per experiment.
- Running ARTEX against the range needs an ethics review first.

## Next steps

- Build the labeling tool and label AIR-DS v1.0.0. Compare with the author's labels when v1.2.0 is released.
- ~~Score the stock alerts against those labels (gap A baseline).~~ Done: [`Docs/alert-baseline.md`](Docs/alert-baseline.md).
- ~~Build and score detector 2, fixed rules from pre-run guidance.~~ Done: [`Docs/fixed-rules.md`](Docs/fixed-rules.md).
- Read the two papers in `Docs/` for overlap with gaps A–C.
- Pull ANT's cyber-misuse split once its permanent link is live.
- Check ethics-review requirements, then run the first range experiments.

## Citing

The labels, code and results are archived on Zenodo: Joshua O. Zuniga and Moazzam Khan, *Who Caught the Agent? Reference labels, tooling and detector baselines for AIR-DS-2026-001*, [doi:10.5281/zenodo.25465799](https://doi.org/10.5281/zenodo.25465799). That DOI always resolves to the latest release; each release also has its own (v0.1.0: [10.5281/zenodo.25465801](https://doi.org/10.5281/zenodo.25465801)).

## Licence

This repository is public. Its contents carry three licences, by kind of content; the full texts are in [`LICENSES/`](LICENSES/).

| What | Where | Licence |
|---|---|---|
| Code: programs, scripts, detection rules and range templates | [`Utils/`](Utils/), [`Scripts/`](Scripts/), and the Python build scripts under `Docs/` | MIT ([`LICENSE`](LICENSE)) |
| Writing and figures | This README and [`Docs/`](Docs/), including the paper's LaTeX sources, figures and Word draft | [CC BY 4.0](LICENSES/CC-BY-4.0.txt) |
| Labels and other data derived from AIR-DS-2026-001 | [`labels/`](labels/), the dataset card in [`Utils/labeling/hf/`](Utils/labeling/hf/), and every `.csv` file under `Docs/` | [CC BY-NC 4.0](LICENSES/CC-BY-NC-4.0.txt), inherited from the source dataset: non-commercial use only, with credit to the dataset's author |

Third-party files keep their own licences:

- [`Docs/Sources/2605.21956v1.pdf`](Docs/Sources/2605.21956v1.pdf): CC BY-NC-ND 4.0, © its authors.
- [`Docs/Sources/Cyber_Security_in_the_Age_of_Attack_Agents_A_Timel.pdf`](Docs/Sources/Cyber_Security_in_the_Age_of_Attack_Agents_A_Timel.pdf): CC BY 4.0, © Xavier Bellekens.
- `Docs/Submittals/air-ds-labels-ieee/acm.csl` and `ieee.csl`: CC BY-SA 3.0, from the Citation Style Language project.
- `Docs/Submittals/air-ds-labels-ieee/templates/acm-interim-layout.docx`: ACM's Word template, © ACM.

The fixed rules are written from the published defender guidance listed in [`Docs/fixed-rules/sources.csv`](Docs/fixed-rules/sources.csv); credit for the detection ideas belongs to those sources.

The datasets themselves are not in this repository. Each keeps its own licence; AIR-DS, SecRespond and AIT are non-commercial.
