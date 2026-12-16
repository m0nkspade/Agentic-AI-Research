"""The work database: views over the ingested Parquet, plus derived tables
(proposals, batches) that `propose` rebuilds on every run."""
import duckdb

from . import config
from .adapters import MACROS


def connect():
    if not any(config.RECORDS_DIR.glob("*.parquet")):
        raise SystemExit("nothing ingested yet: run ./labels ingest first")
    config.STORE.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(config.WORK_DB))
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


def table_exists(con, name):
    return con.execute("SELECT count(*) FROM duckdb_tables() WHERE table_name = ?", [name]).fetchone()[0] > 0


def sql(query):
    con = connect()
    rel = con.sql(query)
    if rel is None:
        return
    rel.show(max_width=250, max_rows=200)
