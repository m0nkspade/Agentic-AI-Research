"""Reviewer decisions, kept in labels/decisions.csv (tracked in git).

One row per decision, appended, never edited: the latest row for a batch or a
record wins. A batch decision stores the batch fingerprint it was made on; if
`propose` later changes the batch, the acceptance no longer applies and the
batch shows as changed until someone accepts it again.
"""
import csv
from datetime import datetime, timezone

from . import config

FILE = config.LABELS / "decisions.csv"
FIELDS = ["decided_utc", "labeler", "kind", "batch", "fingerprint", "source", "record_key",
          "decision", "actor_class", "role", "note"]


def read():
    if not FILE.exists():
        return []
    with FILE.open(newline="") as f:
        return list(csv.DictReader(f))


def append(rows):
    config.LABELS.mkdir(parents=True, exist_ok=True)
    new = not FILE.exists()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with FILE.open("a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in FIELDS} | {"decided_utc": now, "labeler": config.labeler()})


def load_into(con):
    """Tables: batch_decisions, rejected, record_decisions (latest row wins)."""
    rows = read()
    # Hand-labelled benign sample rows count as record decisions, older than any
    # explicit decision (an explicit `review decide` on the same record wins).
    sample = config.LABELS / "benign_sample.csv"
    early = []
    if sample.exists():
        with sample.open(newline="") as f:
            for r in csv.DictReader(f):
                if r.get("actor_class", "").strip():
                    early.append({"kind": "record", "source": r["source"], "record_key": r["record_key"],
                                  "decision": "set", "actor_class": r["actor_class"].strip(),
                                  "role": r.get("role", ""), "labeler": r.get("labeler", ""),
                                  "note": ("benign sample. " + r.get("notes", "")).strip()})
    con.execute("""CREATE OR REPLACE TABLE decisions_raw (
        n INTEGER, decided_utc VARCHAR, labeler VARCHAR, kind VARCHAR, batch VARCHAR, fingerprint VARCHAR,
        source VARCHAR, record_key VARCHAR, decision VARCHAR, actor_class VARCHAR, role VARCHAR, note VARCHAR)""")
    allrows = [[i - len(early)] + [r.get(k, "") for k in FIELDS] for i, r in enumerate(early)]
    allrows += [[i] + [r.get(k, "") for k in FIELDS] for i, r in enumerate(rows)]
    if allrows:
        con.executemany("INSERT INTO decisions_raw VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", allrows)
    con.execute("""CREATE OR REPLACE TABLE batch_decisions AS
        SELECT * FROM decisions_raw WHERE kind = 'batch'
        QUALIFY row_number() OVER (PARTITION BY batch ORDER BY n DESC) = 1""")
    con.execute("""CREATE OR REPLACE TABLE rejected AS
        SELECT batch FROM batch_decisions WHERE decision = 'reject'""")
    con.execute("""CREATE OR REPLACE TABLE record_decisions AS
        SELECT * FROM decisions_raw WHERE kind = 'record'
        QUALIFY row_number() OVER (PARTITION BY source, record_key ORDER BY n DESC) = 1""")
