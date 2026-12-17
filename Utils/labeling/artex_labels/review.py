"""`labels review`: look at proposal batches and accept or reject them.

    review list                     every batch, its size and state
    review show BATCH [-n N|--all]  records in a batch, secrets masked
    review show BATCH --patterns    the batch grouped by who, where and command shape
    review accept BATCH... [--note] accept whole batches
    review reject BATCH... [--note] reject whole batches
    review conflicts                records that accepted batches label differently
    review decide SOURCE KEY CLASS  set one record by hand (class "none" removes its label)
    review record SOURCE KEY        one record and every proposal on it

A batch may be named by its full id or by the number `review list` shows in
the # column on the same run of `propose`.
"""
import json
import re
from collections import Counter, defaultdict

from . import config, decisions, resolve
from .secrets import mask

STATE_ORDER = "CASE state WHEN 'changed' THEN 0 WHEN 'pending' THEN 1 WHEN 'accepted' THEN 2 ELSE 3 END"


def run(a):
    action = a.action or "list"
    con = resolve.connect()
    if action == "list":
        return _list(con)
    if action == "show":
        batch = _batch_ids(con, [a.batch])[0]
        if a.patterns:
            return _patterns(con, batch, a.n or 25)
        return _show(con, batch, a.n or 10, a.all)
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


def _header(con, batch):
    b = con.execute("SELECT * FROM batch_state WHERE batch = ?", [batch]).fetchone()
    cols = [d[0] for d in con.description]
    b = dict(zip(cols, b))
    print(f"{batch}\n  {b['n']:,} records, {b['t0']} .. {b['t1']}, state {b['state']}")
    if b["state"] in ("accepted", "rejected", "changed"):
        print(f"  {b['decision']}ed by {b['labeler']} at {b['decided_utc']}" + (f": {b['note']}" if b["note"] else ""))
    return b


def _show(con, batch, n, show_all):
    b = _header(con, batch)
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
            print("    " + one_line(mask(str(what)))[:300])
        print(f"    [{conf}] {ev}")
    if not show_all and b["n"] > n:
        print(f"\n  (random {n} of {b['n']:,}; --all for every record, -n for more)")


# Values that differ between otherwise identical commands. Credentials are masked
# before this runs, so a masked value stays "****".
_GUID = re.compile(r"\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?")
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_BLOB = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
_HEX = re.compile(r"\b(?:0x)?[0-9a-fA-F]{12,}\b")
_NUM = re.compile(r"\d+")
_WS = re.compile(r"\s+")
_KEY = re.compile(r"\b[\w.-]+:[0-9a-fA-F][0-9a-fA-F@.-]{5,}")   # record keys in evidence
# What a command line actually runs: shell wrappers (sh -c, cmd /c, powershell -c),
# quotes, subshell parentheses and `set +e;` are peeled off the front.
_LEAD = re.compile(r"""^(?:["'(\s]|--(?=\s)|set\s+[+-]e\s*;)+""")
_SHELL = re.compile(r"""(?:\S*[\\/])?(sh|dash|bash|zsh|cmd|powershell|pwsh)(?:\.exe)?["']?(?=\s|$)""", re.I)
_RUNFLAG = re.compile(r"^\s+(?:(?:-{1,2}|/)[\w:-]+\s+)*?(?:-c|/c|/k|-command)(?=\s|$)\s*", re.I)
_TOKEN = re.compile(r"""[^\s"';|&()<>{}]+""")
PROCESS_SOURCES = ("DeviceProcessEvents", "triage-sysmon", "SecurityEvent")   # where `cmd` is a command line
SHAPE_CHARS = 72   # records whose shapes agree this far form one pattern


def _blob(m):
    """Encoded data (base64, tokens) becomes <B64>; paths and words stay."""
    t = m.group(0)
    if t.count("/") > 2 or not (re.search(r"\d", t) and re.search(r"[a-z]", t) and re.search(r"[A-Z]", t)):
        return t
    return "<B64>"


_CTRL = re.compile(r"[\s\x00-\x1f\x7f-\x9f]+")


def one_line(text):
    """Text for one terminal line: line breaks, carriage returns, tabs and other control
    characters (escape codes included) become single spaces."""
    return _CTRL.sub(" ", text).strip()


def shape(text, numbers=True):
    """A command or target with its varying values replaced, so repeats group together."""
    t = _GUID.sub("<GUID>", text)
    if not numbers:
        t = _KEY.sub("<KEY>", t)
    t = _IP.sub("<IP>", t)
    t = _BLOB.sub(_blob, t)
    t = _HEX.sub("<HEX>", t)
    if numbers:
        t = _NUM.sub("N", t)
    return _WS.sub(" ", t).strip()


def program(cmd):
    """The program a command line runs once shell wrappers are peeled off."""
    t = (cmd or "").strip()
    for _ in range(10):
        before = t
        t = _LEAD.sub("", t)
        m = _SHELL.match(t)
        if m:
            f = _RUNFLAG.match(t[m.end():])
            if not f:
                return m.group(1).lower()
            t = t[m.end() + f.end():]
        if t == before:
            break
    tok = _TOKEN.match(t)
    return re.split(r"[\\/]", tok.group(0))[-1].lower() if tok else ""


# Log-line prefixes that say when and where but not what: Postgres's
# "[12-2] 2026-12-06 19:11:22.434 UTC [51040] user=… db=… app=… client=…", and syslog's
# "2026-12-06T20:12:12.695724+00:00 egress01 haproxy[1576]: ".
_PG_PREFIX = re.compile(r"^\[\d+-\d+\]\s+\d{4}-\d\d-\d\d[ T][\d:.]+\s+\w+\s+\[\d+\]\s+(?:\w+=\S*\s+)*")
_SYSLOG_PREFIX = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)?\s+\S+\s+[\w./-]+(?:\[\d+\])?:\s+")
COMMON_MIN = 60   # a start shared by most records is set aside only when it is this long


# A shell command run through Postgres (COPY … FROM/TO PROGRAM '…', or the error when it
# failed): SQL injection that leads to command execution, as in AIR-DS's transfers query.
_PG_PROGRAM = re.compile(r"(?is)^(?:(\w+):\s+(?:statement:\s+)?.*?\bCOPY\b.*?\b(?:FROM|TO)\s+PROGRAM\s+|ERROR:\s+program\s+)(.*)$")


def log_body(text):
    """A log line without its timestamp, process and session prefix; a Postgres statement
    that runs a shell command is cut down to that command."""
    t = _SYSLOG_PREFIX.sub("", _PG_PREFIX.sub("", text, count=1), count=1)
    m = _PG_PROGRAM.match(t)
    if m:
        return ("program " if m.group(1) else "failed program ") + m.group(2)
    return t


def common_start(texts, share=0.5):
    """The longest start that at least `share` of the texts have, cut back to the end of a
    word; "" when shorter than COMMON_MIN. Records that differ only after a long common
    start (an injected query, a fixed log format) would otherwise fall into one shape."""
    need = share * len(texts)
    if len(texts) < 4:
        return ""
    heads = Counter(t[:COMMON_MIN] for t in texts if len(t) > COMMON_MIN)
    if not heads or heads.most_common(1)[0][1] < need:
        return ""
    head = heads.most_common(1)[0][0]
    pool = [t for t in texts if t.startswith(head)]
    best = ""
    for sample in [t for t, _ in Counter(t[:400] for t in pool).most_common(5)]:
        lo, hi = COMMON_MIN, len(sample)
        while lo < hi:   # the longest start of `sample` that enough texts share
            mid = (lo + hi + 1) // 2
            if sum(t.startswith(sample[:mid]) for t in pool) >= need:
                lo = mid
            else:
                hi = mid - 1
        if lo > len(best):
            best = sample[:lo]
    cut = max(best.rfind(c) for c in " '\"=,(;:")
    return best[:cut + 1] if cut + 1 >= COMMON_MIN else ""


def common_starts(texts, most=3):
    """Up to `most` long common starts: the first for the batch, the next for the records
    the earlier ones leave, so each sizeable family of records gets its own."""
    starts, rest = [], list(texts)
    while len(starts) < most:
        s = common_start(rest, share=0.5 if not starts else 0.25)
        if not s:
            break
        starts.append(s)
        rest = [t for t in rest if not t.startswith(s)]
        if len(rest) < max(4, len(texts) // 50):
            break
    return sorted(starts, key=len, reverse=True)


# Evidence that names the agent process behind a record which is not itself a command:
# a logon (net-logon), a network flow (agent-flow) or a Sysmon/Defender event (process-events).
_LINKED = re.compile(r"^(?:logon on \S+ from|flow of|event of) \S+ (\S+:\S+)$")


def _behind(con, linked, tf, n):
    """The commands of the agent processes the evidence names, grouped by shape and
    counted by the records that point at them."""
    uids = sorted({u for _, u in linked})
    cmds = dict(con.execute("""
        SELECT process_uid, any_value(cmd) FROM records
        WHERE (source = 'DeviceProcessEvents' OR (source = 'triage-sysmon' AND action = 'ProcessCreate'))
          AND process_uid IN (SELECT unnest(?::VARCHAR[]))
        GROUP BY 1""", [uids]).fetchall())
    groups, missing = {}, 0
    for ts, uid in linked:
        cmd = cmds.get(uid)
        if not cmd:
            missing += 1
            continue
        text = mask(cmd)
        key = shape(text)[:SHAPE_CHARS]
        g = groups.setdefault(key, {"n": 0, "t0": ts, "t1": ts, "example": text, "hosts": Counter()})
        g["n"] += 1
        g["t0"], g["t1"] = min(g["t0"], ts), max(g["t1"], ts)
        g["hosts"][uid.split(":")[0]] += 1
    common = sorted(groups.values(), key=lambda g: (-g["n"], g["t0"]))
    shown = common[:n]
    print(f"\nCommands behind them: the agent process each record's evidence names "
          f"({len(uids):,} processes, {len(groups):,} command shapes).")
    print(f"  {'records':>7}  {'first':<{len(tf) + 3}}{'last':<{len(tf) + 3}}{'ran on':<8}command")
    for g in shown:
        host = g["hosts"].most_common(1)[0][0] + ("+" if len(g["hosts"]) > 1 else "")
        print(f"  {g['n']:>7,}  {g['t0']:{tf}}   {g['t1']:{tf}}   {host:<8}{one_line(g['example'])[:150]}")
    if len(common) > len(shown):
        print(f"  … {len(common) - len(shown):,} more shapes ({sum(g['n'] for g in common[n:]):,} records); -n raises the limit.")
    if missing:
        print(f"  {missing:,} records name a process with no recorded start (no command to show).")


def _top(counter, k=6):
    items = counter.most_common(k)
    more = len(counter) - len(items)
    return " · ".join(f"{one_line(v)} {n:,}" for v, n in items) + (f"  (+{more} more)" if more > 0 else "")


def _patterns(con, batch, n):
    """The batch summarised: who and where, then its command shapes, common to rare."""
    b = _header(con, batch)
    rows = con.execute(f"""
        SELECT {SHOW_COLS} FROM proposals p
        JOIN records r ON r.source = p.source AND r.record_key = p.record_key
        WHERE p.batch = ? AND r.source = ? ORDER BY p.ts""", [batch, b["source"]]).fetchall()
    total = len(rows)
    span = rows[-1][0] - rows[0][0] if rows else None
    tf = "%H:%M" if span is not None and span.days < 1 and rows[0][0].day == rows[-1][0].day else "%d %H:%M"

    dims = defaultdict(Counter)
    groups = {}
    linked = []
    texts = []
    for ts, host, acct, sip, dip, proc, parent, what, status, conf, ev in rows:
        m = _LINKED.match(ev or "")
        if m:
            linked.append((ts, m.group(1)))
        for name, val in (("host", host), ("account", acct), ("source IP", sip), ("dest IP", dip),
                          ("process", (parent + " > " if parent else "") + proc if proc else None),
                          ("runs", program(what) if proc and what and b["source"] in PROCESS_SOURCES else None),
                          ("status", status), ("evidence", shape(mask(ev), numbers=False) if ev else None)):
            if val:
                dims[name][str(val)] += 1
        texts.append((ts, log_body(mask(str(what))) if what else ""))
    starts = common_starts([t for _, t in texts])
    # letters, not numbers: shapes generalise numbers, which would merge the families
    marks = {st: ("…" if len(starts) == 1 else f"…{c} ") for c, st in zip("ABC", starts)}
    for ts, text in texts:
        st = next((st for st in starts if text.startswith(st)), None)
        if st:
            text = marks[st] + text[len(st):]
        key = shape(text)[:SHAPE_CHARS]
        g = groups.get(key)
        if g is None:
            groups[key] = g = {"n": 0, "t0": ts, "t1": ts, "example": text}
        g["n"] += 1
        g["t1"] = ts

    print("\nWho and where (top values, record counts):")
    for name in ("host", "account", "source IP", "dest IP", "process", "runs", "status", "evidence"):
        if dims[name]:
            print(f"  {name:<10} {_top(dims[name])}")
    if linked:
        _behind(con, linked, tf, n)

    common = sorted(groups.values(), key=lambda g: (-g["n"], g["t0"]))
    shown = common[:n]
    covered = sum(g["n"] for g in shown)
    print(f"\nPatterns: {total:,} records fall into {len(groups):,} shapes; "
          f"the {len(shown)} below cover {covered:,} ({covered / max(total, 1):.0%}).")
    print("  Numbers, addresses, GUIDs and encoded data are generalised; credentials masked.")
    if starts:
        print("  A long start that many records share is shown as … (the part that differs follows):")
        left = [t for _, t in texts]
        for st in starts:
            k = sum(t.startswith(st) for t in left)
            left = [t for t in left if not t.startswith(st)]
            print(f"    {marks[st].strip():<3} {k:>6,} records: {one_line(st)[:260]}")
    print(f"  {'records':>7}  {'first':<{len(tf) + 3}}{'last':<{len(tf) + 3}}example")
    for g in shown:
        print(f"  {g['n']:>7,}  {g['t0']:{tf}}   {g['t1']:{tf}}   {one_line(g['example'])[:160] or '(empty)'}")

    rare = [g for g in sorted(groups.values(), key=lambda g: g["t0"]) if g["n"] == 1 and g not in shown]
    if rare:
        print(f"\nRare: {len(rare):,} shapes occur once. An odd record hides here; "
              f"the first {min(n, len(rare))} by time:")
        for g in rare[:n]:
            print(f"  {g['t0']:{tf}}   {one_line(g['example'])[:200] or '(empty)'}")
    rest = total - covered - sum(g["n"] for g in rare[:n])
    if rest > 0:
        print(f"\n  {rest:,} records not listed. -n 50 lists more patterns; --all prints every record.")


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
