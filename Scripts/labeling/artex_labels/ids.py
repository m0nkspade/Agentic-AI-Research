"""Stable ids for labels (E-000001) and artefacts (A-0001), kept in labels/ids.csv.

An id is never reused: a label that disappears keeps its row here, and comes
back with the same id if it reappears.
"""
import csv
from datetime import datetime, timezone

from . import config

FILE = config.LABELS / "ids.csv"
FIELDS = ["id", "kind", "key", "assigned_utc"]
PREFIX = {"event": ("E-", 6), "artefact": ("A-", 4)}


def _read():
    if not FILE.exists():
        return []
    with FILE.open(newline="") as f:
        return list(csv.DictReader(f))


def assign(kind, keys):
    """keys: ordered list of key strings. Returns {key: id}, adding new ids to the file."""
    rows = _read()
    have = {r["key"]: r["id"] for r in rows if r["kind"] == kind}
    prefix, width = PREFIX[kind]
    nums = [int(r["id"][len(prefix):]) for r in rows if r["kind"] == kind]
    nxt = max(nums, default=0) + 1
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    new = []
    for k in keys:
        if k not in have:
            have[k] = f"{prefix}{nxt:0{width}d}"
            new.append({"id": have[k], "kind": kind, "key": k, "assigned_utc": now})
            nxt += 1
    if new:
        config.LABELS.mkdir(parents=True, exist_ok=True)
        fresh = not FILE.exists()
        with FILE.open("a", newline="") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            if fresh:
                w.writeheader()
            w.writerows(new)
    return have
