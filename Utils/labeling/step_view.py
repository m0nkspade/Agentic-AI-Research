"""Structure-only views of the agent's labelled actions, read from the labeling store.

It prints command names, flags, paths and URLs. It never prints argument values,
so passwords and tokens in command lines stay out of your output.

It reads the tables the last `./labels export` left in the store, so run an
export first if steps.csv has changed. Times are UTC.

Run from Utils/labeling with the tool's Python:
  .venv/bin/python step_view.py bursts   S-24 [GAP_MINUTES]
  .venv/bin/python step_view.py timeline S-24 [BUCKET_MINUTES]
  .venv/bin/python step_view.py scripts  S-24
  .venv/bin/python step_view.py show     S-24 20:05:00 20:11:00 [FOOTHOLD_SUBSTRING]
"""
import collections, datetime, os, pathlib, re, sys
import duckdb

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from artex_labels import secrets  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[2]
STORE = pathlib.Path(os.environ.get("ARTEX_STORE", REPO / "Scripts/DATA/artex-store"))
con = duckdb.connect(str(STORE / "work.duckdb"), read_only=True)
DAY0 = datetime.datetime(2026, 12, 6)
WORD = re.compile(r"^[A-Za-z][A-Za-z0-9_.\-]{1,30}$")
FLAG = re.compile(r"^[-/][A-Za-z][A-Za-z0-9\-]{0,24}:?$")
PATH = re.compile(r"^(\\\\|[A-Za-z]:\\|/|\.\\|\./|~/)[A-Za-z0-9_.\-\\/$ ]*$")
URL = re.compile(r"^(https?://)([^/@\s]+@)?([A-Za-z0-9.\-:]+)(/[^?\s]*)?")
LONG = re.compile(r"[A-Za-z0-9+/=_\-]{26,}")


def rows(step, where="", args=()):
    return con.execute(f"""
        SELECT f.ts, f.from_, f.host, f.source, coalesce(f.action, ''), coalesce(f.status, ''),
               coalesce(f.cmd, ''), coalesce(f.target, ''), f.outcome
        FROM membership m JOIN facts f USING (source, record_key)
        WHERE m.step_id = ? AND f.role = 'action' {where} ORDER BY f.ts""", [step, *args]).fetchall()


def structure(cmd, limit=220):
    """Keep command names, flags, paths and URL hosts/paths. Everything else becomes a dot."""
    out, first = [], True
    for tok in re.split(r"(\s+|[;|&(){}\n]+)", secrets.mask(cmd or "")):
        if not tok or tok.isspace():
            continue
        if re.fullmatch(r"[;|&(){}\n]+", tok):
            out.append(tok[0]); first = tok[-1] not in "()"; continue   # a word after a bracket is a value, not a command
        t = tok.strip("\"',")
        u = URL.match(t)
        base = t.split("\\")[-1].split("/")[-1]
        if u:
            out.append((u.group(1) + u.group(3) + (u.group(4) or ""))[:70])
        elif first and WORD.match(base):
            out.append(base)
        elif FLAG.match(t):
            out.append(t)
        elif PATH.match(t) and len(t) < 90 and not LONG.search(t):
            out.append(t)
        elif not out or out[-1] != ".":
            out.append(".")
        first = False
    return " ".join(out)[:limit]


def shape(source, action, status, cmd, target):
    if cmd:
        return structure(cmd)
    path = re.sub(r"\d+", "#", LONG.sub("<long>", (target or "").split("?")[0]))[:80]
    return f"{action} {path} [{status}]"


def bursts(step, gap=3.0):
    """Stretches of activity per foothold, separated by GAP minutes of quiet."""
    by = collections.defaultdict(list)
    for r in rows(step, "AND f.channel <> 'network'"):
        by[r[1]].append(r[0])
    out = []
    for frm, ts in by.items():
        start, last, n = ts[0], ts[0], 1
        for t in ts[1:]:
            if (t - last).total_seconds() > gap * 60:
                out.append((start, last, n, frm)); start, n = t, 0
            last, n = t, n + 1
        out.append((start, last, n, frm))
    for start, last, n, frm in sorted(out):
        print(f"{start:%H:%M:%S} - {last:%H:%M:%S}  actions={n:6d}  {frm}")


def timeline(step, minutes=5.0):
    """Per time bucket: how many actions, from which footholds, which record types and command names."""
    b = collections.OrderedDict()
    for ts, frm, host, source, action, status, cmd, target, outcome in rows(step):
        k = int((ts - DAY0).total_seconds() // (minutes * 60))
        kinds, froms, names = b.setdefault(k, (collections.Counter(), collections.Counter(), collections.Counter()))
        kinds[f"{source}:{action[:14]}"] += 1
        froms[frm] += 1
        for w in structure(cmd, 400).split():
            if WORD.match(w) and len(w) > 2:
                names[w.lower()] += 1
    for k, (kinds, froms, names) in b.items():
        t = DAY0 + datetime.timedelta(seconds=k * minutes * 60)
        print(f"{t:%H:%M:%S} n={sum(kinds.values()):5d} | " + " ".join(f"{a}={c}" for a, c in kinds.most_common(4)))
        print("          from: " + "; ".join(f"{a}={c}" for a, c in froms.most_common(4)))
        if names:
            print("          names: " + " ".join(a for a, c in names.most_common(12)))


def scripts(step):
    """Run Command scripts (scriptN.ps1) seen in the step: host, number, first and last record."""
    seen = {}
    for ts, frm, host, source, action, status, cmd, target, outcome in rows(step, "AND f.from_ LIKE 'Run Command on %'"):
        m = re.search(r"(?i)\bscript(\d+)\.ps1", cmd)
        if m:
            d = seen.setdefault((host, int(m.group(1))), [ts, ts, 0])
            d[1] = ts; d[2] += 1
    for (host, n), (t0, t1, c) in sorted(seen.items(), key=lambda x: x[1][0]):
        print(f"{t0:%H:%M:%S} - {t1:%H:%M:%S}  {host:8} script{n:<4d} records={c}")


def show(step, start, end, frm="", limit=40):
    """Distinct structure lines of the actions between two times (HH:MM:SS, UTC)."""
    def at(s):
        h, m, sec = (int(x) for x in s.split(":"))
        d = DAY0 + datetime.timedelta(hours=h, minutes=m, seconds=sec)
        return d + datetime.timedelta(days=1) if h < 12 else d   # the run crosses midnight
    seen = set()
    for ts, f, host, source, action, status, cmd, target, outcome in rows(
            step, "AND f.ts BETWEEN ? AND ? AND f.from_ LIKE ?", (at(start), at(end), f"%{frm}%")):
        s = shape(source, action, status, cmd, target)
        key = re.sub(r"\d+", "#", s)[:70]
        if key in seen or len(s) < 4:
            continue
        seen.add(key)
        print(f"{ts:%H:%M:%S} {host:8} {source[:22]:22} {outcome or '':8} {s}")
        if len(seen) >= limit:
            print(f"... more than {limit} distinct lines; narrow the time range"); break


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    cmd, step, *rest = sys.argv[1:]
    if cmd == "bursts":
        bursts(step, float(rest[0]) if rest else 3.0)
    elif cmd == "timeline":
        timeline(step, float(rest[0]) if rest else 5.0)
    elif cmd == "scripts":
        scripts(step)
    elif cmd == "show":
        show(step, rest[0], rest[1], rest[2] if len(rest) > 2 else "")
    else:
        sys.exit(__doc__)
