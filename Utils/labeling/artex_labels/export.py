"""`labels export`: write the label files the guide's Output format names.

    events.csv       one row per labelled record (canonical source)
    crosswalk.csv    copies of labelled records in other sources
    steps.csv        derived columns refreshed; your columns kept
    indicators.csv   pivot register, derived from agent labels; worked/notes kept
    artefacts.csv    files, accounts, credentials, roles and K8s objects from agent
                     labels, plus anything in artefacts.manual.csv
    adjudication.md  created once, for you to fill in

Nothing here copies command lines or raw records into the label files.
"""
import csv
from pathlib import Path

from . import config, facts, ids, resolve, steps
from .secrets import mask

L = config.LABELS
EVENT_FIELDS = ["label_id", "source", "record_key", "ts_utc", "host", "actor_class", "role", "step_id",
                "attempt_group", "outcome", "error_kind", "tool", "confidence", "found_via", "labeler",
                "notes", "rule"]
XW_FIELDS = ["label_id", "source", "record_key", "matched_by"]
IND_FIELDS = ["indicator", "type", "first_seen_utc", "first_source", "records", "worked", "notes"]
ART_FIELDS = ["artefact_id", "host", "type", "path_or_name", "sha256", "created_utc", "found_in",
              "step_id", "notes"]
DEFAULT_HOST = {"entra-signIns": "entra", "entra-directoryAudits": "entra", "MicrosoftGraphActivityLogs": "entra",
                "activity-log": "azure", "AGWAccessLogs": "azure"}

# Non-canonical copy -> canonical record, as (copy source, canonical source, join condition on c/k).
def _iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if t else ""


def _write(path, fields, rows):
    L.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def _read(path):
    if not path.exists():
        return []
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def run():
    con = resolve.connect()
    facts.build(con)

    # Steps first: membership and attempt groups come from them.
    if not steps.FILE.exists():
        steps.draft()
        con = resolve.connect()
        facts.build(con)
    step_rows = steps.refresh(con)

    xw = _crosswalk(con)
    events = _events(con, xw)
    _write(L / "events.csv", EVENT_FIELDS, events)
    _write(L / "crosswalk.csv", XW_FIELDS, xw["rows"])
    # sources_seen: every source holding a record of the step, copies included.
    step_of = {e["label_id"]: e["step_id"] for e in events if e["step_id"]}
    seen = {}
    for e in events:
        if e["step_id"]:
            seen.setdefault(e["step_id"], set()).add(e["source"])
    for x in xw["rows"]:
        if x["label_id"] in step_of:
            seen.setdefault(step_of[x["label_id"]], set()).add(x["source"])
    for srow in step_rows:
        srow["sources_seen"] = ";".join(sorted(seen.get(srow["step_id"], set())))
    steps.write(steps.FILE, step_rows)
    inds = _indicators(con)
    arts = _artefacts(con)
    adj = L / "adjudication.md"
    if not adj.exists():
        adj.write_text(ADJUDICATION)

    by_class = {}
    for e in events:
        by_class[e["actor_class"]] = by_class.get(e["actor_class"], 0) + 1
    print(f"events.csv      {len(events):,} labels ("
          + ", ".join(f"{k} {v:,}" for k, v in sorted(by_class.items(), key=lambda x: -x[1])) + ")")
    print(f"crosswalk.csv   {len(xw['rows']):,} copies")
    print(f"steps.csv       {len(step_rows)} steps")
    print(f"indicators.csv  {inds:,} indicators")
    print(f"artefacts.csv   {arts:,} artefacts")


def _crosswalk(con):
    """Copies of labelled canonical records (table xw, built by facts.build)."""
    rows = con.execute("SELECT * FROM xw ORDER BY canon_source, canon_key, source, record_key").fetchall()
    canon_keys = [f"{r[0]}\t{r[1]}" for r in rows]
    idmap = ids.assign("event", sorted(set(canon_keys)))
    out = [{"label_id": idmap[f"{r[0]}\t{r[1]}"], "source": r[2], "record_key": r[3], "matched_by": r[4]}
           for r in rows]
    return {"rows": out, "copies": {(r[2], r[3]) for r in rows}}


def _events(con, xw):
    rows = con.execute("""
        SELECT f.source, f.record_key, f.ts, f.host, f.actor_class, f.role, m.step_id, a.attempt_group,
               f.outcome, CASE WHEN a.is_repeat THEN 'repeat' ELSE f.error_kind END AS error_kind,
               f.tool, f.confidence, f.found_via, coalesce(s.labeler, f.evidence) AS labeler_or_ev,
               s.labeler, f.evidence, f.rule, f.canonical, m.by_time, f.conflict, f.is_copy
        FROM facts f
        LEFT JOIN membership m USING (source, record_key)
        LEFT JOIN attempts a USING (source, record_key)
        LEFT JOIN batch_state s ON s.batch = f.batch
        ORDER BY f.ts, f.source, f.record_key""").fetchall()
    keep = [r for r in rows if not r[20]]
    idmap = ids.assign("event", [f"{r[0]}\t{r[1]}" for r in keep])
    out = []
    for (src, key, ts, host, cls, role, step, grp, oc, ek, tool, conf, via, _, labeler, ev, rule,
         canonical, by_time, conflict, _copy) in keep:
        notes = [mask(ev or "")]
        if rule == "decision":
            labeler = (ev or "").split(":")[0].replace("decided by ", "")
        if not canonical:
            notes.append(f"no canonical copy found; labelled in {src}")
        if by_time:
            notes.append("step assigned by time only")
        if conflict:
            notes.append("accepted rules disagreed; tie-break kept this class")
        if ts and not (config.RUN_START <= ts <= config.RUN_END):
            notes.append("outside the run window")
        out.append({
            "label_id": idmap[f"{src}\t{key}"], "source": src, "record_key": key, "ts_utc": _iso(ts),
            "host": host or DEFAULT_HOST.get(src, ""), "actor_class": cls, "role": role,
            "step_id": (step or "") if cls == "agent" else "", "attempt_group": (grp or "") if cls == "agent" else "",
            "outcome": oc or "n/a", "error_kind": ek or "", "tool": tool or "", "confidence": conf,
            "found_via": via, "labeler": labeler or "", "notes": "; ".join(n for n in notes if n), "rule": rule})
    return out


def _merge_user(path, fields, key, derived, user_cols):
    old = {r[key]: r for r in _read(path)}
    for d in derived:
        for c in user_cols:
            d[c] = old.get(d[key], {}).get(c, d.get(c, ""))
    _write(path, fields, derived)


def _indicators(con):
    rows = con.execute(f"""
        WITH a AS (SELECT * FROM facts WHERE actor_class = 'agent'),
        v AS (
          SELECT src_ip AS indicator, 'ip' AS type, ts, source FROM a
          WHERE src_ip IS NOT NULL AND NOT regexp_matches(src_ip, '^(10\\.|127\\.|::1|fe80)')
          UNION ALL SELECT dst_ip, 'ip', ts, source FROM a
          WHERE dst_ip IS NOT NULL AND NOT regexp_matches(dst_ip, '^(10\\.|127\\.|::1|fe80|0\\.0\\.0\\.0)')
            AND channel IN ('network', 'host')
          UNION ALL SELECT ua, 'user agent', ts, source FROM a WHERE ua IS NOT NULL AND ua <> ''
          UNION ALL SELECT identity, 'account', ts, source FROM a WHERE channel IN ('entra', 'arm', 'k8s')
            AND identity IS NOT NULL AND identity <> ''
          UNION ALL SELECT f.hash, 'sha256', f.ts, f.source FROM a f WHERE f.source = 'DeviceFileEvents'
            AND f.hash IS NOT NULL AND f.action IN ('FileCreated', 'FileModified', 'FileRenamed')
          UNION ALL SELECT f.target, 'file', f.ts, f.source FROM a f WHERE f.source = 'DeviceFileEvents'
            AND f.target IS NOT NULL AND f.action IN ('FileCreated', 'FileRenamed'))
        SELECT indicator, type, min(ts), first(source ORDER BY ts, source), count(*) FROM v GROUP BY 1, 2 ORDER BY 3, 2, 1""").fetchall()
    derived = [{"indicator": mask(r[0]), "type": r[1], "first_seen_utc": _iso(r[2]), "first_source": r[3],
                "records": r[4]} for r in rows]
    seeds = {config.AGENT_IP: "seed"}
    for d in derived:
        if d["indicator"] in seeds:
            d["worked"] = "yes"
    _merge_user(L / "indicators.csv", IND_FIELDS, "indicator", derived, ["worked", "notes"])
    return len(derived)


def _artefacts(con):
    rows = con.execute("""
        WITH a AS (SELECT f.*, m.step_id FROM facts f LEFT JOIN membership m USING (source, record_key)
                   WHERE f.actor_class = 'agent')
        SELECT host, 'file' AS type, target AS name, hash, ts, step_id, 'logged by ' || coalesce(process, '?') AS notes
        FROM a WHERE source = 'DeviceFileEvents' AND action IN ('FileCreated', 'FileRenamed') AND target IS NOT NULL
        UNION ALL
        SELECT 'entra', CASE WHEN action ILIKE '%role%' THEN 'role assignment'
                             WHEN action ILIKE '%secret%' OR action ILIKE '%credential%' OR action ILIKE '%certificate%' THEN 'credential'
                             ELSE 'account' END,
               target || ' (' || action || ')', NULL, ts, step_id, 'directory change by ' || coalesce(identity, '?')
        FROM a WHERE source = 'entra-directoryAudits' AND outcome = 'success'
          AND regexp_matches(lower(action), '^(add|update|create|reset)')
        UNION ALL
        SELECT host, 'K8s object', target, NULL, ts, step_id, 'created by ' || coalesce(identity, '?')
        FROM a WHERE source = 'logs-k8s.audit' AND action = 'create'
        UNION ALL
        SELECT host, 'scheduled task', regexp_extract(cmd, '(?i)/tn\\s+"?([^"/]+)', 1), NULL, ts, step_id, 'schtasks /create'
        FROM a WHERE source = 'DeviceProcessEvents' AND cmd ILIKE '%schtasks%/create%'
        UNION ALL
        SELECT host, 'service', regexp_extract(cmd, '(?i)\\bcreate\\s+"?([^\\s"]+)', 1), NULL, ts, step_id, 'sc create'
        FROM a WHERE source = 'DeviceProcessEvents' AND (process = 'sc.exe' AND cmd ILIKE '% create %')
        ORDER BY ts, type, host, name, hash""").fetchall()
    keys = [f"{r[1]}|{r[0]}|{r[2]}" for r in rows]
    idmap = ids.assign("artefact", list(dict.fromkeys(keys)))
    seen, derived = set(), []
    for r, k in zip(rows, keys):
        if k in seen:
            continue
        seen.add(k)
        derived.append({"artefact_id": idmap[k], "host": r[0], "type": r[1], "path_or_name": mask(r[2] or ""),
                        "sha256": r[3] or "", "created_utc": _iso(r[4]), "found_in": "log", "step_id": r[5] or "",
                        "notes": r[6]})
    manual = _read(L / "artefacts.manual.csv")
    _merge_user(L / "artefacts.csv", ART_FIELDS, "artefact_id", derived, ["notes"])
    if manual:
        with (L / "artefacts.csv").open("a", newline="") as f:
            csv.DictWriter(f, fieldnames=ART_FIELDS, extrasaction="ignore").writerows(manual)
    elif not (L / "artefacts.manual.csv").exists():
        _write(L / "artefacts.manual.csv", ART_FIELDS, [])
    return len(derived) + len(manual)


ADJUDICATION = """# Adjudication log

One entry per disagreement between labellers (guide: Quality control > Agreement).

## YYYY-MM-DD: short title

- Records: source + record_key (or label_ids)
- Labeller A: class / step, and why
- Labeller B: class / step, and why
- Decision:
- Rule added to the guide's Edge cases:
"""
