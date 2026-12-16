"""`labels sample`: draw the benign sample to label by hand (guide: Pass 3).

Writes labels/benign_sample.csv: a fixed random draw of canonical records in
the run window that no rule proposed, per source. Fill in actor_class (and
notes) by hand; export picks filled rows up as labels with found_via = search.
Running it again keeps rows already in the file and only tops sources up.
The summary column holds no command lines (the file is tracked in git): read
a record in full with `labels review record SOURCE KEY`.
"""
import csv

from . import config, store
from .secrets import mask

FILE = config.LABELS / "benign_sample.csv"
FIELDS = ["source", "record_key", "ts_utc", "host", "summary", "actor_class", "role", "labeler", "notes"]
SOURCES = ("DeviceProcessEvents", "SecurityEvent", "AGWAccessLogs", "entra-signIns", "entra-directoryAudits",
           "MicrosoftGraphActivityLogs", "activity-log", "logs-k8s.audit", "zeek-conn", "PSTranscript_CL",
           "DeviceFileEvents")


def run(per_source=200, seed=7):
    con = store.connect()
    have = []
    if FILE.exists():
        with FILE.open(newline="") as f:
            have = list(csv.DictReader(f))
    taken = {(r["source"], r["record_key"]) for r in have}
    count = {}
    for r in have:
        count[r["source"]] = count.get(r["source"], 0) + 1
    con.execute(f"SELECT setseed({(seed % 1000) / 1000})")
    added = []
    for src in SOURCES:
        need = per_source - count.get(src, 0)
        if need <= 0:
            continue
        rows = con.execute(f"""
            SELECT r.source, r.record_key, r.ts, r.host,
                   concat_ws(' | ', r.account, r.src_ip, r.process, r.action, r.status)
            FROM (SELECT * EXCLUDE (raw) FROM records WHERE source = ? AND canonical
                  AND ts BETWEEN getvariable('run_start') AND getvariable('run_end')) r
            WHERE NOT EXISTS (SELECT 1 FROM proposals p WHERE p.source = r.source AND p.record_key = r.record_key)
            ORDER BY hash(r.record_key || '{seed}') LIMIT {need * 2}""", [src]).fetchall()
        for s, k, ts, h, summ in rows:
            if (s, k) in taken or need <= 0:
                continue
            added.append({"source": s, "record_key": k, "ts_utc": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                          "host": h or "", "summary": mask(summ or "")[:200]})
            need -= 1
    config.LABELS.mkdir(parents=True, exist_ok=True)
    with FILE.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(have + added)
    print(f"{len(added)} records added, {len(have) + len(added)} in {FILE}. Fill in actor_class by hand.")
