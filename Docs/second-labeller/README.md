# Second-labeller study

Measures how far an independent labeller agrees with the frozen labels in `labels/`, as
Cohen's kappa, and estimates both kinds of label error: false labels (records labelled
agent that are not) and misses (agent records left unlabelled).

**If you are the second labeller, stop here.** Label the sample with `./labels blind` from
`Utils/labeling` (`./labels blind help` explains how). Here, open only `sample.csv` and your
own sheet: the other files, once they exist, show the labels.

| file | what it is |
|---|---|
| `sample.csv` | 300 records from the run window (6 Dec 18:42 to 7 Dec 00:09 UTC), keys only, shuffled. No label, rule or stratum. |
| `<name>.csv` | a second labeller's filled-in copy of `sample.csv` (`actor_class`, `notes`) |
| `agreement.md`, `agreement.csv` | kappa with 95% bootstrap intervals, per-stratum results, false-label and miss rates |
| `compared-<name>.csv` | row by row: stratum, our label, theirs |

The sample was drawn by `Utils/labeling/second_labeller.py draw` (seed 2027) from six strata:
agent actions, agent effects, lab operator, benign automation, unlabelled records within 2
minutes of agent activity on the same host, and other unlabelled records in the run window.
Canonical records only, with the triage sources left out (a second labeller should not
download the triage archives, which hold live attack tools). The stratum sizes are in the
script and in `agreement.md`; they are left out here so that the sample's make-up gives the
second labeller no prior.

To score a returned sheet, from `Utils/labeling`:

```bash
.venv/bin/python second_labeller.py score ../../Docs/second-labeller/moazzam-khan.csv
```

Kappa is reported for agent versus not agent and for three classes (agent, lab-operator,
other), on the sample as drawn and weighted by stratum size. Blank rows and `unknown` are
counted and left out of kappa. Unlabelled records count as not agent.
