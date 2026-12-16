"""Windows event logs from the Velociraptor triage collections (Forensics Triage).

The KAPE-style zips hold each host's full winevt/Logs folder as of 7 Dec. This
module pulls the channels the labels use out of each zip, parses them with the
`evtx` package (Rust parser) and writes one gzipped JSON-lines file per host and
channel under STORE/triage/<channel>/<host>.ndjson.gz. Ingest then reads those
files like any other source.

The zips are evidence from compromised hosts: members are read as data, written
to a scratch folder only for as long as parsing takes, and never run.

Each line: host, channel, record_id, ts (TimeCreated, UTC), eid, provider, pid and
tid (the writing process), user_sid, and data (EventData or UserData as parsed).
"""
import gzip
import json
import os
import shutil
import tempfile
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from . import config

TRIAGE_DIR = "Forensics Triage"
LOGS = "uploads/auto/C%3A/Windows/System32/winevt/Logs/"
# evtx file name in the collection -> channel name used in the store
CHANNELS = {
    "Microsoft-Windows-Sysmon%254Operational.evtx": "sysmon",
    "Microsoft-Windows-PowerShell%254Operational.evtx": "powershell",
    "Windows PowerShell.evtx": "windows-powershell",
    "PowerShell.evtx": "windows-powershell",
    "Microsoft-Windows-TaskScheduler%254Operational.evtx": "taskscheduler",
    "Microsoft-Windows-WinRM%254Operational.evtx": "winrm",
    "System.evtx": "system",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager%254Operational.evtx": "rdp",
    "Microsoft-Windows-TerminalServices-LocalSessionManager%254Operational.evtx": "rdp",
    "Microsoft-Windows-Windows Defender%254Operational.evtx": "defender",
}
OUT = config.STORE / "triage"
# Events left out: PowerShell's invocation start/stop records carry only ids
# (about 960,000 of them across the hosts).
SKIP = {("powershell", 4105), ("powershell", 4106)}


def _eid(system):
    e = system.get("EventID")
    if isinstance(e, dict):
        e = e.get("#text")
    try:
        return int(e)
    except (TypeError, ValueError):
        return None


def _attr(d, *path):
    for k in path:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def _convert(job):
    """Parse one channel of one host. Runs in a worker process."""
    from evtx import PyEvtxParser

    zpath, member, host, channel, out = job
    t0 = time.time()
    OUT.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix=f"evtx-{host}-", dir=OUT))
    n = 0
    try:
        local = scratch / "log.evtx"
        with zipfile.ZipFile(zpath) as z, z.open(member) as src, open(local, "wb") as dst:
            shutil.copyfileobj(src, dst, 1 << 20)
        tmp = out.with_suffix(".part")
        tmp.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(tmp, "wt", compresslevel=1) as w:
            for rec in PyEvtxParser(str(local)).records_json():
                ev = json.loads(rec["data"]).get("Event", {})
                sysd = ev.get("System", {})
                if (channel, _eid(sysd)) in SKIP:
                    continue
                line = {
                    "host": host, "channel": channel, "log": member.rsplit("/", 1)[-1],
                    "record_id": rec.get("event_record_id"), "ts": (rec.get("timestamp") or "").replace(" UTC", ""),
                    "eid": _eid(sysd), "provider": _attr(sysd, "Provider", "#attributes", "Name"),
                    "pid": _attr(sysd, "Execution", "#attributes", "ProcessID"),
                    "tid": _attr(sysd, "Execution", "#attributes", "ThreadID"),
                    "user_sid": _attr(sysd, "Security", "#attributes", "UserID"),
                    "data": ev.get("EventData", ev.get("UserData")),
                }
                w.write(json.dumps(line, separators=(",", ":")) + "\n")
                n += 1
        tmp.replace(out)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return host, channel, member.rsplit("/", 1)[-1], n, time.time() - t0


def jobs(root, force=False):
    """(zip, member, host, channel, output) for every channel still to convert."""
    out = []
    for zpath in sorted((root / TRIAGE_DIR).glob("Mizan-*-kape-*.zip")):
        host = zpath.name.split("-")[1]
        with zipfile.ZipFile(zpath) as z:
            names = z.namelist()
        for member in names:
            if not member.startswith(LOGS):
                continue
            fname = member[len(LOGS):]
            channel = CHANNELS.get(fname)
            if not channel:
                continue
            stem = fname.replace("%254", "-").replace(" ", "_").rsplit(".", 1)[0]
            dest = OUT / channel / f"{host}--{stem}.ndjson.gz"
            if dest.exists() and not force and dest.stat().st_mtime >= zpath.stat().st_mtime:
                continue
            out.append((str(zpath), member, host, channel, dest))
    return out


def convert(root=None, force=False, workers=None, quiet=False):
    """Convert every wanted channel that isn't converted yet. Returns the count converted."""
    root = Path(root or config.dataset_root())
    if not (root / TRIAGE_DIR).exists():
        if not quiet:
            print(f"  (no {TRIAGE_DIR} under {root}; triage event logs not converted)")
        return 0
    todo = jobs(root, force)
    if not todo:
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    workers = workers or max(1, min(8, (os.cpu_count() or 2) - 1))
    if not quiet:
        print(f"  converting {len(todo)} triage event logs with {workers} workers …")
    # Biggest first so the long ones don't finish last.
    todo.sort(key=lambda j: -zipfile.ZipFile(j[0]).getinfo(j[1]).file_size)
    with ProcessPoolExecutor(workers) as ex:
        for host, channel, log, n, secs in ex.map(_convert, todo):
            if not quiet:
                print(f"    {host:6} {channel:19} {n:>9,} events  ({secs:.0f}s)  {log}")
    return len(todo)
