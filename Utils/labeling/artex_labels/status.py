"""`labels status`: what is ingested, proposed, reviewed and exported."""
import csv
import json

from . import config, store


def run():
    meta = config.STORE / "ingest.json"
    if not meta.exists():
        print("Nothing ingested yet: ./labels ingest")
        return
    info = json.loads(meta.read_text())
    srcs = info.get("sources", {})
    q = sum(1 for v in srcs.values() if v.get("quarantine"))
    total = sum(v.get("records", 0) for v in srcs.values() if not v.get("quarantine"))
    used = sorted({v.get("dataset", info.get("dataset", "?")) for v in srcs.values()})
    print("Dataset   " + "\n          ".join(used))
    if config.dataset_root() == config.SANDISK and any(u != str(config.SANDISK) for u in used):
        print("          (the SanDisk is mounted now: ./labels ingest to read everything from it)")
    print(f"Ingested  {len(srcs) - q} sources, {total:,} records, plus {q} quarantined ({config.STORE})")
    con = store.connect()
    if store.table_exists(con, "proposals"):
        from . import resolve
        resolve.build(con)
        for state, b, n in con.execute(
                "SELECT state, count(*), sum(n) FROM batch_state GROUP BY 1 ORDER BY 1").fetchall():
            print(f"Batches   {state:<9} {b:>4} batches {n:>9,} records")
        by = con.execute("SELECT actor_class, count(*) FROM labels GROUP BY 1 ORDER BY 2 DESC").fetchall()
        print("Labels    " + (", ".join(f"{c} {n:,}" for c, n in by) or "none accepted yet"))
    else:
        print("Proposals none yet: ./labels propose")
    ev = config.LABELS / "events.csv"
    if ev.exists():
        with ev.open(newline="") as f:
            n = sum(1 for _ in csv.reader(f)) - 1
        print(f"Exported  {n:,} labels in {ev}")
    else:
        print("Exported  nothing yet: ./labels export")
    print(f"Labeller  {config.labeler()}  (set ARTEX_LABELER to change)")
