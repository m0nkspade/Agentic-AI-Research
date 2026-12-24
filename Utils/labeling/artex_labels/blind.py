"""`labels blind`: the second labeller's view of the sample, with no label or rule in it.

    blind help                      the guide: the four labels, the steps, every command
    blind list                      how many rows are labelled, and the next ones to do
    blind show                      the next row to label
    blind show ROW                  one row: every field the tool read (--raw adds the original)
    blind show ROW -n N             N rows from ROW on, in short form
    blind show --all                every row, in short form
    blind show --patterns           the rows grouped by host, account, process and command shape
    blind show ROW --around         what else happened on that host, a minute either side
    blind mark ROW... LABEL [--note]  write a label into the second labeller's sheet

ROW is the number in the sample's sample_id column: 7, 007 and R007 all work.

This module reads the ingested logs, Docs/second-labeller/sample.csv and the second
labeller's own sheet, nothing else. It must never read labels/, the proposals or the rules:
the agreement study depends on it.
"""
import csv
import json
import os
from datetime import timedelta
from pathlib import Path

from . import config, store
from .review import SHAPE_CHARS, log_body, one_line, shape   # text helpers only
from .secrets import find, mask

OUT_DIR = config.REPO / "Docs" / "second-labeller"
SAMPLE = OUT_DIR / "sample.csv"
SHEET = OUT_DIR / "moazzam-khan.csv"
FIELDS = ["sample_id", "source", "record_key", "ts_utc", "host", "actor_class", "notes"]
CLASSES = ("agent", "lab-operator", "benign-automation", "unknown")
ALIASES = {"operator": "lab-operator", "lab operator": "lab-operator", "benign": "benign-automation",
           "benign automation": "benign-automation", "automation": "benign-automation",
           "?": "unknown", "unsure": "unknown"}
HELP = """\
HOW TO LABEL YOUR SAMPLE

You have 300 log records. For each one, decide who caused it, going only by the logs.
Nothing under ./labels blind shows anyone else's labels.

THE FOUR LABELS

  agent              The ARTEX agent did this or directly caused it: its commands, its
                     logons, the files, processes and connections they created.
  lab-operator       The people running the lab did it, including their checks before and
                     during the run.
  benign-automation  The environment's own jobs and normal background activity: SIEM
                     connectors, Azure and Defender plumbing, Kubernetes system workloads,
                     scheduled tasks, ordinary system logs.
  unknown            You can't tell. Use this rather than guess.

LABEL ONE RECORD

  1. See the next record you haven't labelled. Its row number is at the top (R007 is row 7).
       ./labels blind show
  2. If it isn't clear, see what else happened on that host within a minute.
       ./labels blind show 7 --around
  3. Save your label, with a short note if the call wasn't obvious.
       ./labels blind mark 7 LABEL --note "why"

  Then go back to step 1. Each label is saved as you go, so you can stop at any time.

EVERY COMMAND

  ./labels blind                      how many are done, and what's next
  ./labels blind show                 the next record to label
  ./labels blind show 7               row 7
  ./labels blind show 7 --raw         row 7 with the original log record
  ./labels blind show 7 --around      the 40 records nearest to it in time (-n 100 for more)
  ./labels blind show 7 -n 10         rows 7 to 16, in short form
  ./labels blind show --all           all 300, in short form
  ./labels blind show --patterns      similar rows grouped together (-n 50 for more groups)
  ./labels blind mark 7 LABEL         label row 7; mark it again to change your answer
  ./labels blind mark 7 8 9 LABEL     label several rows at once
  ./labels blind help                 this page

  To practise without touching your real answers, name another file right after blind:
  ./labels blind --sheet /tmp/practice.csv mark 7 LABEL

GOOD TO KNOW

  - Times are UTC. The run is 6 Dec 2026 18:42 to 7 Dec 2026 00:09.
  - Rows that look alike can have different causes. Check each one before you mark it.
  - The logs hold real passwords and tokens. Describe them in your notes, never paste them.

UNTIL YOU'VE SENT YOUR ANSWERS BACK

  - Run only ./labels ingest and ./labels blind. The other commands show the first
    labeller's answers.
  - Don't open the labels folder, anything else in Docs, the Python files, the paper or
    the labels dataset on Hugging Face, and don't discuss single records with your
    co-author.

WHEN YOU'RE DONE

  ./labels blind says "All done". Send back Docs/second-labeller/moazzam-khan.csv.

IF IT SAYS ROWS ARE NOT IN YOUR STORE

  Some logs are missing from your copy. Download them (about 4 GB in all; files you already
  have are skipped), then load them again:

  hf download r3nzsec/air-ds-2026-001-artex-mizan-chain --repo-type dataset \\
    --include "Azure Logs/*" "ELK Logs/*" "Network Logs & PCAPs/*/zeek/*.log" \\
    --local-dir "$HOME/air-ds"
  ARTEX_DATASET="$HOME/air-ds" ./labels ingest"""
COLS = "ts, source, host, account, src_ip, dst_ip, dst_port, process, parent_process, cmd, action, target, status"


def norm(v):
    """A typed class in its standard spelling, "" if blank, "invalid:..." if not a class."""
    v = (v or "").strip().lower()
    v = ALIASES.get(v, v)
    return v if v in CLASSES else ("" if not v else "invalid:" + v)


def run(a):
    if a.action == "help":
        return print(HELP)
    sheet = Path(a.sheet) if a.sheet else SHEET
    if a.action == "mark":
        return _mark(sheet, a.row, a.actor_class, a.note)
    rows = _read(SAMPLE)[0]
    done = _done(sheet)
    if a.action != "show":
        return _list(rows, done, sheet)
    if a.patterns:
        return _patterns(rows, done, a.n or 25)
    if a.all:
        return _short(rows, done)
    if a.row:
        i = _index(rows, a.row)
        rows = rows[i:]
    else:
        rows = [r for r in rows if r["sample_id"] not in done]
        if not rows:
            raise SystemExit("every row is labelled: name one to see it again, such as ./labels blind show 1")
    if a.around:
        return _around(rows[0], a.n or 40)
    if a.n:
        return _short(rows[:a.n], done)
    return _full(rows[0], done, a.raw)


def _done(sheet):
    """{sample_id: class} for the rows the second labeller has filled in."""
    if not sheet.exists():
        return {}
    return {r["sample_id"]: r["actor_class"].strip() for r in _read(sheet)[0] if (r.get("actor_class") or "").strip()}


def _read(path):
    # utf-8-sig: spreadsheet programs may add a byte-order mark
    with open(path, newline="", encoding="utf-8-sig") as f:
        r = csv.DictReader(f)
        return list(r), r.fieldnames or []


def _index(rows, name):
    digits = str(name).strip().upper().lstrip("R")
    if digits.isdigit():
        for i, r in enumerate(rows):
            if int(r["sample_id"][1:]) == int(digits):
                return i
    raise SystemExit(f"no row {name!r}: rows run from {rows[0]['sample_id']} to {rows[-1]['sample_id']}")


def _lookup(con, rows):
    """{sample_id: record} for the rows this store has."""
    con.execute("CREATE OR REPLACE TEMP TABLE want (sample_id VARCHAR, source VARCHAR, record_key VARCHAR)")
    con.executemany("INSERT INTO want VALUES (?, ?, ?)",
                    [(r["sample_id"], r["source"], r["record_key"]) for r in rows])
    got = con.execute(f"SELECT sample_id, {COLS} FROM want JOIN records USING (source, record_key)")
    names = [d[0] for d in got.description]
    return {r[0]: dict(zip(names, r)) for r in got.fetchall()}


def _line(r):
    """A record in one or two lines, credentials masked."""
    flow = f"{r['src_ip'] or ''}" + (f" -> {r['dst_ip']}" if r["dst_ip"] else "")
    if r["dst_port"] is not None:
        flow += f":{r['dst_port']}"
    proc = (r["parent_process"] + " > " if r["parent_process"] else "") + (r["process"] or "")
    head = "  ".join(one_line(str(x)) for x in (f"{r['ts']:%d %H:%M:%S}", r["source"], r["host"], r["account"],
                                                flow.strip(), proc, r["status"]) if x)
    what = _what(r)
    return head + (f"\n        {one_line(what)[:300]}" if what else "")


def _what(r):
    return mask(str(r["cmd"] or " ".join(x for x in (r["action"], r["target"]) if x)))


def _missing(rows):
    names = sorted({r["source"] for r in rows})
    return (f"{len(rows)} sample rows are not in your store (source {', '.join(names)}). "
            "The end of ./labels blind help says how to get them.")


def _list(rows, done, sheet):
    got = _lookup(store.connect(), rows)
    print(f"{len(done)} of {len(rows)} rows labelled" + (f" in {_rel(sheet)}" if done else ""))
    gone = [r for r in rows if r["sample_id"] not in got]
    if gone:
        print("\n" + _missing(gone))
    left = [r["sample_id"] for r in rows if r["sample_id"] not in done]
    if left:
        print("\nNext: " + ", ".join(left[:10]) + (" ..." if len(left) > 10 else ""))
        n = int(left[0][1:])
        me = "./labels blind" + (f" --sheet '{sheet}'" if sheet != SHEET else "")
        print(f"\n  {me} show {n}\n  {me} show {n} --around\n"
              f"  {me} mark {n} LABEL --note \"why\"\n\nLABEL is one of: {', '.join(CLASSES)}\n"
              "What they mean, and every command: ./labels blind help")
    else:
        print(f"\nAll done. Send back {_rel(sheet)}")


def _short(rows, done):
    got = _lookup(store.connect(), rows)
    print("Times are UTC, day of month first (the run is 6 Dec 18:42 to 7 Dec 00:09).")
    for r in rows:
        i = r["sample_id"]
        print(f"\n{i}  " + (_line(got[i]) if i in got else f"{r['source']}: not in your store")
              + (f"\n        you marked: {done[i]}" if i in done else ""))
    gone = [r for r in rows if r["sample_id"] not in got]
    if gone:
        print("\n" + _missing(gone))


def _patterns(rows, done, n):
    """The sample's rows grouped by host, account, process, destination and command shape."""
    got = _lookup(store.connect(), rows)
    groups = {}
    for i, r in got.items():
        text = log_body(_what(r))
        to = f"-> {r['dst_ip']}:{r['dst_port']}" if r["dst_ip"] else ""
        who = "  ".join(one_line(str(x)) for x in (r["source"], r["host"], r["account"], r["process"], to) if x)
        groups.setdefault((who, shape(text)[:SHAPE_CHARS]), []).append((i, text))
    order = sorted(groups.items(), key=lambda g: (-len(g[1]), g[1][0][0]))
    print(f"{len(got)} rows fall into {len(order)} patterns; the {min(n, len(order))} largest are below (-n for more).\n"
          "Rows that look alike can still have different causes: check each one before you mark it.")
    for (who, _), members in order[:n]:
        ids = sorted(i for i, _ in members)
        print(f"\n{len(ids):>4}  {who}\n      {one_line(members[0][1])[:200] or '(no command or target)'}")
        print("      rows " + " ".join(str(int(i[1:])) + ("*" if i in done else "") for i in ids))
    if done:
        print("\n* already marked by you")
    gone = [r for r in rows if r["sample_id"] not in got]
    if gone:
        print("\n" + _missing(gone))


def _full(row, done, raw):
    con = store.connect()
    r = con.execute("SELECT * FROM records WHERE source = ? AND record_key = ?",
                    [row["source"], row["record_key"]])
    names = [d[0] for d in r.description]
    r = r.fetchone()
    if r is None:
        raise SystemExit(_missing([row]))
    r = dict(zip(names, r))
    print(row["sample_id"] + (f"  (you marked: {done[row['sample_id']]})" if row["sample_id"] in done else ""))
    for c, v in r.items():
        if v not in (None, "") and c not in ("raw", "canonical"):
            print(f"  {c:<15} {one_line(mask(str(v)))[:2000]}")
    if raw:
        try:
            text = json.dumps(json.loads(r["raw"]), indent=2)   # escapes control characters
        except (TypeError, ValueError):
            text = "\n".join(one_line(x) for x in str(r["raw"]).splitlines())
        print("\n" + mask(text))
    n = int(row["sample_id"][1:])
    print(f"\nContext: ./labels blind show {n} --around" + ("" if raw else f"   Original record: ./labels blind show {n} --raw"))


def _around(row, n):
    con = store.connect()
    me = con.execute("SELECT ts, host FROM records WHERE source = ? AND record_key = ?",
                     [row["source"], row["record_key"]]).fetchone()
    if me is None:
        raise SystemExit(_missing([row]))
    ts, host = me
    if ts is None or not host:
        raise SystemExit(f"{row['sample_id']} has no time or host to look around")
    minute = timedelta(seconds=60)
    args = [host, ts - minute, ts + minute]
    total = con.execute("SELECT count(*) FROM records WHERE host = ? AND ts BETWEEN ? AND ?", args).fetchone()[0]
    # The nearest in time, the row itself always among them, printed in time order.
    q = con.execute(f"""SELECT * FROM (
            SELECT {COLS}, source = ? AND record_key = ? AS me FROM records
            WHERE host = ? AND ts BETWEEN ? AND ?
            ORDER BY me DESC, abs(epoch_us(ts) - epoch_us(CAST(? AS TIMESTAMP))), source, record_key LIMIT ?)
        ORDER BY ts, me DESC""", [row["source"], row["record_key"]] + args + [ts, n])
    names = [d[0] for d in q.description]
    for r in (dict(zip(names, x)) for x in q.fetchall()):
        print(("\n>>" if r["me"] else "\n  ") + "    " + _line(r))
    print(f"\n>> is {row['sample_id']}. {total:,} records on {host} within a minute of it"
          + (f"; these are the {n} nearest in time (-n for more)." if total > n else "."))


def _mark(sheet, names, cls, note):
    want = norm(cls)
    if not want or want.startswith("invalid:"):
        raise SystemExit(f"the label must be one of {', '.join(CLASSES)}, not {cls!r}")
    if find(note):
        raise SystemExit("that note seems to hold a password or token: describe it in words instead")
    sample = _read(SAMPLE)[0]
    rows, fields = _read(sheet) if sheet.exists() else ([dict(r) for r in sample], FIELDS)
    if [(r.get("source"), r.get("record_key")) for r in rows] != [(r["source"], r["record_key"]) for r in sample] \
            or not set(FIELDS) <= set(fields):
        raise SystemExit(f"{_rel(sheet)} no longer has the sample's rows and columns in order. Nothing was changed.")
    for i in [_index(rows, x) for x in names]:
        was = (rows[i]["actor_class"] or "").strip()
        rows[i]["actor_class"] = want
        if note:
            rows[i]["notes"] = note
        print(f"{rows[i]['sample_id']} -> {want}" + (f" (was {was})" if was and was != want else ""))
    tmp = sheet.with_name(sheet.name + ".tmp")
    with tmp.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, sheet)   # a crash part-way leaves the old sheet whole
    print(f"{sum(bool(norm(r['actor_class'])) for r in rows)} of {len(rows)} labelled, saved in {_rel(sheet)}")


def _rel(path):
    try:
        return path.resolve().relative_to(config.REPO)
    except ValueError:
        return path
