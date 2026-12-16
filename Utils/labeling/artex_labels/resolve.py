"""Turn proposals and decisions into labels.

A record's label is, in order:
  1. its latest per-record decision (`review decide`), or none if that says "none";
  2. else the best proposal from an accepted batch: lowest tier, then highest
     confidence. Proposals in pending, changed or rejected batches do not count.

A record is in conflict when accepted proposals give it two different classes
(unknown does not count). Conflicts keep the tie-break winner and are listed by
`review conflicts`.
"""
from . import decisions, store


def build(con):
    if not store.table_exists(con, "proposals"):
        raise SystemExit("no proposals yet: run ./labels propose first")
    decisions.load_into(con)
    con.execute("""
        CREATE OR REPLACE TABLE batch_state AS
        SELECT b.*, d.decision, d.fingerprint AS decided_fp, d.labeler, d.decided_utc, d.note,
               CASE WHEN d.decision IS NULL THEN 'pending'
                    WHEN d.decision = 'reject' THEN 'rejected'
                    WHEN d.fingerprint = b.fingerprint THEN 'accepted'
                    ELSE 'changed' END AS state
        FROM batches b LEFT JOIN batch_decisions d USING (batch)""")
    con.execute("""
        CREATE OR REPLACE TABLE rd AS
        SELECT d.source, d.record_key, r.ts, r.host, d.actor_class, coalesce(nullif(d.role, ''), 'action') AS role,
               d.note, d.labeler
        FROM record_decisions d JOIN (SELECT source, record_key, ts, host FROM records
                                      WHERE source IN (SELECT DISTINCT source FROM record_decisions)) r
          ON r.source = d.source AND r.record_key = d.record_key""")
    con.execute("""
        CREATE OR REPLACE TABLE labels AS
        WITH acc AS (
          SELECT p.* FROM proposals p JOIN batch_state s USING (batch)
          WHERE s.state = 'accepted' AND p.rule <> 'decision'),
        conflicts AS (
          SELECT source, record_key FROM acc WHERE actor_class <> 'unknown'
          GROUP BY 1, 2 HAVING count(DISTINCT actor_class) > 1),
        winner AS (
          SELECT * FROM acc QUALIFY row_number() OVER (
            PARTITION BY source, record_key ORDER BY tier, crank_(confidence), rule) = 1),
        dec AS (
          SELECT source, record_key, ts, host, 'decision' AS rule, 0 AS tier, actor_class, role,
                 'high' AS confidence, 'search' AS found_via, 'decided by ' || labeler || ': ' || note AS evidence,
                 0 AS pass, 'decision' AS batch
          FROM rd)
        SELECT w.*, c.source IS NOT NULL AS conflict FROM winner w
        LEFT JOIN conflicts c USING (source, record_key)
        WHERE NOT EXISTS (SELECT 1 FROM rd WHERE rd.source = w.source AND rd.record_key = w.record_key)
        UNION ALL BY NAME
        SELECT *, false AS conflict FROM dec WHERE actor_class <> 'none'""")


def connect():
    """A store connection with the labels table built."""
    con = store.connect()
    con.execute("CREATE OR REPLACE MACRO crank_(c) AS CASE c WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END")
    build(con)
    return con
