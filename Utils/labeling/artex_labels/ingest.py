"""`labels ingest`: load every source into one Parquet file per source.

Each record keeps its full raw JSON in `raw`, so a label always points back to
exactly what the dataset holds.
"""
import glob
import json
import time
from datetime import datetime, timezone

import duckdb

from . import config, store
from .adapters import ADAPTERS, COLUMNS, MACROS


def connect(path=":memory:", read_only=False):
    con = duckdb.connect(str(path), read_only=read_only)
    if str(path) == ":memory:":
        # Ingest opens one of these per run and runs alone, so leftovers are stale.
        spill = config.STORE / "ingest.tmp"
        store.clear_stale_spill(spill)
        store.limit_spill(con, spill)
    if not read_only:
        for m in MACROS:
            con.execute(m)
    return con


def _sql_list(files):
    return "[" + ", ".join("'" + f.replace("'", "''") + "'" for f in files) + "]"


def build_query(con, a, files):
    fl = _sql_list(files)
    if a.query:
        q = a.query.replace("{files}", fl)
        # custom queries set only some columns; pad them out to the common schema
        have = {r[0] for r in con.execute(f"DESCRIBE {q}").fetchall()}
        cols = ", ".join(f"CAST({n} AS {t}) AS {n}" if n in have else f"CAST(NULL AS {t}) AS {n}"
                         for n, t in COLUMNS)
        return f"SELECT {cols} FROM ({q})"
    exprs = []
    sel = dict(a.select)
    sel.setdefault("source", f"'{a.name}'")
    sel.setdefault("canonical", a.canonical)
    sel.setdefault("raw", "CAST(j AS VARCHAR)")
    for n, t in COLUMNS:
        e = sel.get(n)
        exprs.append(f"CAST({e} AS {t}) AS {n}" if e else f"CAST(NULL AS {t}) AS {n}")
    return (f"SELECT {', '.join(exprs)} FROM (SELECT json AS j, filename AS f FROM "
            f"read_json_objects({fl}, format='{a.fmt}', filename=true))")


def resolve(a, root):
    files = []
    for p in a.paths:
        files += sorted(glob.glob(str(root / p)))
    return files


def run(only=None, quiet=False):
    root = config.dataset_root()
    if not root.exists():
        if root == config.SANDISK:
            raise SystemExit(f"the SanDisk isn't mounted (looked for {root}). Plug it in and run this again,\n"
                             "or set ARTEX_DATASET to another copy. Only ingest needs it: review, propose,\n"
                             "steps and export read the store.")
        raise SystemExit(f"dataset not found at {root} (set by ARTEX_DATASET)")
    config.RECORDS_DIR.mkdir(parents=True, exist_ok=True)
    config.QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    if not quiet:
        print(f"Reading {root}")
        if root != config.SANDISK:
            print("  (ARTEX_DATASET points away from the SanDisk: any source this copy lacks keeps its\n"
                  "   earlier ingest.)")
    if not only or any(o.startswith("triage-") for o in only):
        from . import triage
        triage.convert(root, quiet=quiet)
    con = connect()
    manifest_path = config.STORE / "ingest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    manifest["dataset"] = str(root)
    for a in ADAPTERS:
        if only and a.name not in only:
            continue
        files = resolve(a, root)
        if not files:
            prev = manifest.get("sources", {}).get(a.name)
            if prev:
                print(f"  {a.name:28} no files under {root}; keeping the copy ingested from "
                      f"{prev.get('dataset', '?')} on {prev.get('ingested_utc', '?')[:10]}")
            else:
                print(f"  {a.name:28} no files under {root}; skipped")
            continue
        out = (config.QUARANTINE_DIR if a.quarantine else config.RECORDS_DIR) / f"{a.name}.parquet"
        t0 = time.time()
        if a.quarantine:
            fl = _sql_list(files)
            # Elastic records carry an _id; Zeek and Suricata lines don't, so hash the line.
            q = (f"SELECT '{a.name}' AS source, coalesce(json->>'$._id', md5(CAST(json AS VARCHAR))) AS record_key, "
                 f"CAST(json AS VARCHAR) AS raw FROM read_json_objects({fl}, format='{a.fmt}')")
        else:
            q = build_query(con, a, files)
            off = config.CLOCK_OFFSETS.get(a.name, 0)
            if off:
                q = f"SELECT * REPLACE (ts + INTERVAL '{float(off)} seconds' AS ts) FROM ({q})"
        tmp = out.with_suffix(".tmp.parquet")
        con.execute(f"COPY ({q}) TO '{tmp}' (FORMAT parquet, COMPRESSION zstd)")
        if a.post:
            pre = out.with_suffix(".pre.parquet")
            tmp.replace(pre)
            con.execute(f"""COPY ({a.post.format(t=f"read_parquet('{pre}')")})
                            TO '{tmp}' (FORMAT parquet, COMPRESSION zstd)""")
            pre.unlink()
        # Sentinel re-collected some events (same record, later TimeCollected):
        # keep one copy per key and count what was dropped.
        total, distinct = con.execute(
            f"SELECT count(*), count(DISTINCT record_key) FROM read_parquet('{tmp}')").fetchone()
        if total != distinct:
            con.execute(f"""COPY (SELECT * FROM read_parquet('{tmp}')
                              QUALIFY row_number() OVER (PARTITION BY record_key ORDER BY raw) = 1)
                            TO '{out}' (FORMAT parquet, COMPRESSION zstd)""")
            tmp.unlink()
        else:
            tmp.replace(out)
        stats = con.execute(f"""SELECT count(*), count(*) - count(DISTINCT record_key),
                                {'NULL, NULL, NULL' if a.quarantine else 'min(ts), max(ts), count(*) FILTER (WHERE ts IS NULL)'}
                                FROM read_parquet('{out}')""").fetchone()
        n, dup, tmin, tmax, nots = stats
        manifest.setdefault("sources", {})[a.name] = {
            "dataset": str(root), "files": [str(f) for f in files], "records": n, "duplicate_keys": dup,
            "dropped_duplicates": total - distinct,
            "null_ts": nots, "min_ts": str(tmin), "max_ts": str(tmax),
            "quarantine": a.quarantine, "clock_offset_s": config.CLOCK_OFFSETS.get(a.name, 0),
            "ingested_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        flag = f"  (dropped {total - distinct:,} exact duplicates)" if total != distinct else ""
        if dup:
            flag += f"  WARNING {dup} duplicate keys"
        if nots:
            flag += f"  WARNING {nots} records without a time"
        if not quiet:
            span = "quarantined" if a.quarantine else f"{tmin} .. {tmax}"
            print(f"  {a.name:28} {n:>10,} records  {span}  ({time.time() - t0:.0f}s){flag}")
        manifest_path.write_text(json.dumps(manifest, indent=2))
    build_hosts(con)
    return manifest


def build_hosts(con):
    """IP -> host map, from Defender's own view of each device's addresses."""
    rec = config.RECORDS_DIR
    parts = []
    if (rec / "DeviceNetworkEvents.parquet").exists():
        parts.append(f"SELECT src_ip AS ip, host FROM read_parquet('{rec}/DeviceNetworkEvents.parquet') "
                     "WHERE src_ip LIKE '10.%' AND host IS NOT NULL")
    if (rec / "Syslog.parquet").exists():
        parts.append(f"SELECT src_ip AS ip, host FROM read_parquet('{rec}/Syslog.parquet') WHERE src_ip LIKE '10.%'")
    if not parts:
        return
    q = " UNION ALL ".join(parts)
    con.execute(f"""COPY (SELECT ip, arg_max(host, n) AS host, sum(n) AS seen FROM (
                      SELECT ip, host, count(*) AS n FROM ({q}) GROUP BY ip, host) GROUP BY ip ORDER BY ip)
                    TO '{config.STORE}/hosts.parquet' (FORMAT parquet)""")
