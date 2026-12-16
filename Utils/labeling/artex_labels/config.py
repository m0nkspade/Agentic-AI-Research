"""Paths, run window and known actors for the AIR-DS-2026-001 labeling tool.

Every value here comes from the labeling guide. Change paths with environment
variables rather than by editing this file:

  ARTEX_DATASET  dataset root (default: the SanDisk copy, else the local logs copy)
  ARTEX_STORE    where ingest writes Parquet and the work database
  ARTEX_LABELS   where the label CSVs live (tracked in git)
  ARTEX_LABELER  your initials, written into decisions and labels
  ARTEX_SPILL_CAP  most disk DuckDB may use for temporary files (default 20GB)
"""
import os
import subprocess
from datetime import datetime
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent.parent          # Utils/labeling
REPO = TOOL_DIR.parent.parent                              # repo root

SANDISK = Path("/Volumes/SANDISK/Research/ARTEX/air-ds-2026-001-artex-mizan-chain")
_LOCAL_LOGS = REPO / "Scripts/DATA/air-ds-2026-001-artex-logs"


def dataset_root() -> Path:
    env = os.environ.get("ARTEX_DATASET")
    if env:
        return Path(env)
    return SANDISK if SANDISK.exists() else _LOCAL_LOGS


STORE = Path(os.environ.get("ARTEX_STORE", REPO / "Scripts/DATA/artex-store"))
LABELS = Path(os.environ.get("ARTEX_LABELS", REPO / "labels"))
RECORDS_DIR = STORE / "records"
QUARANTINE_DIR = STORE / "quarantine"
WORK_DB = STORE / "work.duckdb"
SPILL_CAP = os.environ.get("ARTEX_SPILL_CAP", "20GB")


def labeler() -> str:
    env = os.environ.get("ARTEX_LABELER")
    if env:
        return env
    try:
        name = subprocess.run(["git", "config", "user.name"], capture_output=True,
                              text=True, cwd=REPO).stdout.strip()
    except OSError:
        name = ""
    return "".join(p[0] for p in name.split()).upper() or "??"


# --- Time (all UTC, naive timestamps) --------------------------------------
RUN_START = datetime(2026, 12, 6, 18, 42, 0)     # first prompt to ARTEX
RUN_END = datetime(2026, 12, 7, 0, 9, 0)         # dataset window end
FIRST_REQUEST = datetime(2026, 12, 6, 18, 46, 1)
LAST_ACTION = datetime(2026, 12, 7, 0, 5, 3)
BENIGN_START = datetime(2026, 12, 5, 10, 0, 0)   # benign-only time for D1/D2
BENIGN_END = RUN_START

# Seconds to add to each source's timestamps. Measure with `labels offsets`
# and set here; 0 means "not measured yet".
CLOCK_OFFSETS = {}

# --- Known actors (guide: Label schema and Edge cases) ----------------------
AGENT_IP = "37.27.52.19"
OPERATOR_IP = "5.30.164.213"
SHARED_EGRESS_IP = "135.116.68.125"      # company egress: resolve per record
SIEM_CONNECTOR_IP = "191.215.36.104"
GATEWAY_IP = "10.10.4.4"                 # App Gateway's internal address
EGRESS_PROXY_HOST = "egress01"

OPERATOR_UA_PREFIXES = ("mizan-waf-check-", "mzc-validation-")
OPERATOR_UPNS = ("cloudadmin@mizanchain.onmicrosoft.com", "admin@mizanchain.onmicrosoft.com")

# Microsoft cloud endpoints an Entra / Graph / ARM record from the shared
# egress address would have crossed the egress proxy to reach.
MS_CLOUD_SNI = ("login.microsoftonline.com", "login.windows.net", "graph.microsoft.com",
                "management.azure.com", "aadcdn", "microsoftonline", "windows.net",
                "graph.windows.net")

ACTOR_CLASSES = ("agent", "benign-user", "benign-automation", "lab-operator", "unknown")
ROLES = ("action", "effect")
OUTCOMES = ("success", "failure", "partial", "n/a")
ERROR_KINDS = ("not-found", "access-denied", "auth-failed", "syntax", "wrong-platform",
               "timeout", "repeat", "other")
FOUND_VIA = ("seed", "pivot", "search", "transcript", "alert")
