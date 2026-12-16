"""`labels review`: look at proposal batches and accept or reject them.

    review list                     every batch, its size and state
    review show BATCH [-n N|--all]  records in a batch, secrets masked
    review accept BATCH... [--note] accept whole batches
    review reject BATCH... [--note] reject whole batches
    review conflicts                records that accepted batches label differently
    review decide SOURCE KEY CLASS  set one record by hand (class "none" removes its label)
    review record SOURCE KEY        one record and every proposal on it

A batch may be named by its full id or by the number `review list` shows in
the # column on the same run of `propose`.
"""
import json

from . import config, decisions, resolve
from .secrets import mask

STATE_ORDER = "CASE state WHEN 'changed' THEN 0 WHEN 'pending' THEN 1 WHEN 'accepted' THEN 2 ELSE 3 END"


def run(a):
    action = a.action or "list"
    con = resolve.connect()
    if action == "list":
        return _list(con)
    if action == "show":
        return _show(con, _batch_ids(con, [a.batch])[0], a.n, a.all)
    if action in ("accept", "reject"):
        return _decide_batches(con, _batch_ids(con, a.batch), action, a.note)
    if action == "conflicts":
        return _conflicts(con, a.n)
    if action == "decide":
        return _decide_record(con, a)
    if action == "record":
        return _record(con, a.source, a.record_key)


def _numbered(con):
    return con.execute(f"""
        SELECT row_number() OVER (ORDER BY tier, rule, source, actor_class, confidence) AS num, *
        FROM batch_state ORDER BY num""").fetchall(), [d[0] for d in con.description]


def _batch_ids(con, names):
    rows, cols = _numbered(con)
    by_num = {str(r[0]): r[cols.index("batch")] for r in rows}
    known = set(by_num.values())
    out = []
    for n in names:
        if n in by_num:
            out.append(by_num[n])
        elif n in known:
            out.append(n)
        else:
            raise SystemExit(f"no batch {n!r}: see ./labels review list")
    return out


def _list(con):
    rows, cols = _numbered(con)
    ix = {c: i for i, c in enumerate(cols)}
    print("Times are UTC, day of month first (the run is 6 Dec 18:42 to 7 Dec 00:09).\n")
    print(f"{'#':>3}  {'state':<9} {'tier':<9} {'records':>8}  {'first':<8} {'last':<8}  batch")
    for r in rows:
        tier = {1: "lineage", 2: "session", 3: "origin", 4: "plumbing", 5: "identity", 0: "decision"}[r[ix["tier"]]]
        print(f"{r[ix['num']]:>3}  {r[ix['state']]:<9} {tier:<9} {r[ix['n']]:>8,}  "
              f"{r[ix['t0']]:%d %H:%M} {r[ix['t1']]:%d %H:%M}  {r[ix['batch']]}")
    counts = con.execute("SELECT state, count(*), sum(n) FROM batch_state GROUP BY 1 ORDER BY 1").fetchall()
    print("\n" + ", ".join(f"{s}: {b} batches ({n:,} records)" for s, b, n in counts))
    nconf = con.execute("SELECT count(*) FROM labels WHERE conflict").fetchone()[0]
    if nconf:
        print(f"{nconf:,} accepted records have conflicting classes: ./labels review conflicts")
    print("Show one with ./labels review show <# or batch>; accept with ./labels review accept <#>...")


SHOW_COLS = """p.ts, r.host, r.account, r.src_ip, r.dst_ip, r.process, r.parent_process,
               coalesce(r.cmd, r.target, r.action) AS what, r.status, p.confidence, p.evidence"""


def _show(con, batch, n, show_all):
    b = con.execute("SELECT * FROM batch_state WHERE batch = ?", [batch]).fetchone()
    cols = [d[0] for d in con.description]
    b = dict(zip(cols, b))
    print(f"{batch}\n  {b['n']:,} records, {b['t0']} .. {b['t1']}, state {b['state']}")
    if b["state"] in ("accepted", "rejected", "changed"):
        print(f"  {b['decision']}ed by {b['labeler']} at {b['decided_utc']}" + (f": {b['note']}" if b["note"] else ""))
    limit = "" if show_all else f"USING SAMPLE {int(n)} ROWS (reservoir, 7)"
    rows = con.execute(f"""
        WITH s AS (SELECT * FROM (SELECT * FROM proposals WHERE batch = ?) {limit})
        SELECT {SHOW_COLS} FROM s p
        JOIN records r ON r.source = p.source AND r.record_key = p.record_key
        WHERE r.source = ? ORDER BY p.ts""", [batch, b["source"]]).fetchall()
    for r in rows:
        ts, host, acct, sip, dip, proc, parent, what, status, conf, ev = r
        bits = [f"{ts:%Y-%m-%d %H:%M:%S}", host or "", acct or "", sip or "", ("-> " + dip) if dip else "",
                (parent + " > " if parent else "") + (proc or ""), status or ""]
        print("\n  " + "  ".join(x for x in bits if x))
        if what:
            print("    " + mask(str(what))[:300])
        print(f"    [{conf}] {ev}")
    if not show_all and b["n"] > n:
        print(f"\n  (random {n} of {b['n']:,}; --all for every record, -n for more)")


def _decide_batches(con, batches, verb, note):
    rows = []
    for batch in batches:
        fp, n = con.execute("SELECT fingerprint, n FROM batches WHERE batch = ?", [batch]).fetchone()
        rows.append({"kind": "batch", "batch": batch, "fingerprint": fp, "decision": verb, "note": note})
        print(f"{verb}ed {batch} ({n:,} records)")
    decisions.append(rows)
    if verb == "reject":
        print("Run ./labels propose again: proposals derived from rejected batches are dropped.")


def _conflicts(con, n):
    rows = con.execute(f"""
        SELECT l.source, l.record_key, l.ts, l.actor_class AS kept, l.rule,
               (SELECT string_agg(p.rule || '=' || p.actor_class, ', ' ORDER BY p.tier)
                FROM proposals p WHERE p.source = l.source AND p.record_key = l.record_key) AS proposals
        FROM labels l WHERE l.conflict ORDER BY l.ts LIMIT {int(n)}""").fetchall()
    if not rows:
        print("No conflicts among accepted batches.")
        return
    for src, key, ts, kept, rule, props in rows:
        print(f"{ts:%H:%M:%S}  {src} {key}\n    kept {kept} ({rule}); proposals: {props}")
    print("\nOverride one with ./labels review decide SOURCE KEY CLASS --note '...'")


def _decide_record(con, a):
    if a.actor_class not in config.ACTOR_CLASSES + ("none",):
        raise SystemExit(f"class must be one of {', '.join(config.ACTOR_CLASSES)} or none")
    if a.role and a.role not in config.ROLES:
        raise SystemExit(f"role must be one of {', '.join(config.ROLES)}")
    n = con.execute("SELECT count(*) FROM records WHERE source = ? AND record_key = ?",
                    [a.source, a.record_key]).fetchone()[0]
    if n != 1:
        raise SystemExit(f"{a.source} {a.record_key} matches {n} records, not 1")
    if not a.note:
        raise SystemExit("give a reason with --note")
    decisions.append([{"kind": "record", "source": a.source, "record_key": a.record_key, "decision": "set",
                       "actor_class": a.actor_class, "role": a.role, "note": a.note}])
    print(f"{a.source} {a.record_key} -> {a.actor_class}. Run ./labels propose to carry it to related records.")


def _record(con, source, key):
    r = con.execute("SELECT * FROM records WHERE source = ? AND record_key = ?", [source, key]).fetchone()
    if r is None:
        raise SystemExit("no such record")
    cols = [d[0] for d in con.description]
    for c, v in zip(cols, r):
        if v is not None and c != "raw":
            print(f"  {c:<15} {mask(str(v))[:300]}")
    raw = dict(zip(cols, r))["raw"]
    try:
        print("  raw            " + mask(json.dumps(json.loads(raw)))[:1500])
    except (TypeError, ValueError):
        print("  raw            " + mask(str(raw))[:1500])
    print("\n  proposals:")
    for p in con.execute("""SELECT p.rule, p.actor_class, p.role, p.confidence, s.state, p.evidence
                            FROM proposals p JOIN batch_state s USING (batch)
                            WHERE p.source = ? AND p.record_key = ? ORDER BY p.tier""", [source, key]).fetchall():
        print(f"    {p[0]:<22} {p[1]:<18} {p[2]:<7} {p[3]:<7} {p[4]:<9} {p[5]}")
    lab = con.execute("SELECT actor_class, rule FROM labels WHERE source = ? AND record_key = ?", [source, key]).fetchone()
    print(f"\n  label: {lab[0]} (from {lab[1]})" if lab else "\n  label: none yet")
