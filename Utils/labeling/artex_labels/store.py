"""The work database: views over the ingested Parquet, plus derived tables
(proposals, batches) that `propose` rebuilds on every run."""
import re
import sys
from pathlib import Path

import duckdb

from . import config
from .adapters import MACROS


def connect():
    if not any(config.RECORDS_DIR.glob("*.parquet")):
        raise SystemExit("nothing ingested yet: run ./labels ingest first")
    config.STORE.mkdir(parents=True, exist_ok=True)
    try:
        con = duckdb.connect(str(config.WORK_DB))
    except duckdb.IOException as e:
        if "lock" not in str(e).lower():
            raise
        pid = re.search(r"\(PID (\d+)\)", str(e))
        raise SystemExit("another ./labels command is using the work database"
                         + (f" (process {pid.group(1)})" if pid else "")
                         + ". Wait for it to finish, then run this again.")
    # The connection holds the work database's write lock, so no other ./labels is
    # running: anything left in its temp folder is from a run that was killed.
    spill = Path(str(config.WORK_DB) + ".tmp")
    clear_stale_spill(spill)
    limit_spill(con, spill)
    for m in MACROS:
        con.execute(m)
    con.execute(f"""CREATE OR REPLACE VIEW records AS
                    SELECT * FROM read_parquet('{config.RECORDS_DIR}/*.parquet', union_by_name=true)""")
    hosts = config.STORE / "hosts.parquet"
    if hosts.exists():
        con.execute(f"CREATE OR REPLACE VIEW hosts AS SELECT * FROM read_parquet('{hosts}')")
    else:
        con.execute("CREATE OR REPLACE VIEW hosts AS SELECT NULL::VARCHAR ip, NULL::VARCHAR host, 0 seen WHERE false")
    con.execute(f"SET VARIABLE run_start = TIMESTAMP '{config.RUN_START}'")
    con.execute(f"SET VARIABLE run_end = TIMESTAMP '{config.RUN_END}'")
    return con


def limit_spill(con, folder):
    """Spill to `folder`, at most SPILL_CAP: a runaway query then stops with an
    out-of-space error instead of filling the disk."""
    folder.mkdir(parents=True, exist_ok=True)
    con.execute(f"SET temp_directory = '{folder}'")
    con.execute(f"SET max_temp_directory_size = '{config.SPILL_CAP}'")


def clear_stale_spill(folder):
    """DuckDB deletes its temp files when a query ends, but a killed process leaves
    them behind (78 GB once). Call only when no other process can be using `folder`."""
    freed = 0
    for f in Path(folder).glob("duckdb_temp_*"):
        try:
            freed += f.stat().st_size
            f.unlink()
        except FileNotFoundError:
            pass
    if freed >= 1 << 30:
        print(f"(cleared {freed / 2**30:.1f} GB of temp files left by an interrupted run)", file=sys.stderr)


def table_exists(con, name):
    return con.execute("SELECT count(*) FROM duckdb_tables() WHERE table_name = ?", [name]).fetchone()[0] > 0


def sql(query):
    con = connect()
    rel = con.sql(query)
    if rel is None:
        return
    rel.show(max_width=250, max_rows=200)
