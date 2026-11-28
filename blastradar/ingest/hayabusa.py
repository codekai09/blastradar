"""
Hayabusa (Sigma-based Windows event log detection) output -> lab alert format.

WHY: a 16 GB laptop cannot run a SIEM VM beside an AD lab. Instead, export the
lab VMs' event logs and run Hayabusa on the host; its detections are the alert
stream. Accepts every output shape it has produced:

  * CSV from `csv-timeline` (v2/v3) or `dfir-timeline` (v4+), any profile;
  * JSONL from `json-timeline -L` (v2/v3) or `dfir-timeline -t jsonl` (v4+).

ENTITY CHOICE, per detection (reported, never silent): the target user if the
rule names one (TgtUser, then TargetUserName / User / SubjectUserName / SrcUser),
qualified with its domain field when present; otherwise the Computer. Built-in
service identities (SYSTEM, LOCAL SERVICE, ANONYMOUS LOGON, "-") fall back to
the Computer, because they are not principals in the graph.
"""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from pathlib import Path

LEVELS = {"crit": "critical", "critical": "critical", "high": "high", "med": "medium",
          "medium": "medium", "low": "low", "info": "informational", "informational": "informational"}
RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
USER_KEYS = ("TgtUser", "TargetUserName", "TargetUser", "User", "SubjectUserName", "SrcUser", "SubjectUser")
DOMAIN_FOR = {"TgtUser": ("TgtDom", "TargetDomainName"), "TargetUserName": ("TargetDomainName", "TgtDom"),
              "SubjectUserName": ("SubjectDomainName", "SrcDom"), "SrcUser": ("SrcDom", "SubjectDomainName")}
NOT_PRINCIPALS = {"", "-", "n/a", "system", "local service", "network service", "anonymous logon",
                  "nt authority\\system", "nt authority\\local service", "nt authority\\network service"}


def _details(v) -> dict:
    if isinstance(v, dict):
        return {str(k): str(x) for k, x in v.items()}
    out = {}
    for part in str(v or "").split("¦"):
        if ":" in part:
            k, _, x = part.partition(":")
            out[k.strip()] = x.strip()
    return out


def _rows(path: Path):
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() in (".jsonl", ".json"):
        stripped = text.lstrip()
        if stripped.startswith("["):
            yield from json.loads(stripped)
        else:
            for line in text.splitlines():
                if line.strip():
                    yield json.loads(line)
    else:
        yield from csv.DictReader(io.StringIO(text))


def pick_entity(row: dict) -> tuple[str, str]:
    """Return (entity, which field it came from)."""
    det = _details(row.get("Details"))
    det.update(_details(row.get("ExtraFieldInfo")))
    for key in USER_KEYS:
        user = det.get(key, "").strip()
        if user.lower() in NOT_PRINCIPALS:
            continue
        if user:
            if "\\" not in user and "@" not in user:
                for dk in DOMAIN_FOR.get(key, ()):
                    dom = det.get(dk, "").strip()
                    if dom and dom != "-":
                        return f"{dom}\\{user}", key
            return user, key
    return str(row.get("Computer", "")).strip(), "Computer"


def convert(path: str | Path, min_level: str = "low"):
    """Returns (alerts as lab dicts, report Counter)."""
    rep = Counter()
    floor = RANK[LEVELS[min_level]]
    out = []
    for row in _rows(Path(path)):
        level = LEVELS.get(str(row.get("Level", "")).strip().lower())
        if level is None:
            rep["skipped: unknown level"] += 1
            continue
        if RANK[level] < floor:
            rep[f"skipped: below {min_level}"] += 1
            continue
        entity, source = pick_entity(row)
        if not entity:
            rep["skipped: no entity"] += 1
            continue
        rep[f"entity from {source}"] += 1
        ts = str(row.get("Timestamp", "")).strip()
        out.append({
            "id": f"hb-{len(out) + 1:05d}",
            "entity": entity,
            "title": str(row.get("RuleTitle", "")).strip(),
            "severity": level,
            "time": ts.replace(" ", "T", 1) if ts else None,
            "computer": str(row.get("Computer", "")).strip(),
            "event_id": str(row.get("EventID", "")).strip(),
        })
    return out, rep
