"""
Lab evaluation: real alerts, real graph, ground truth from the attack you ran.

DESIGN NOTE. Everything else in this repository is synthetic. This module is
the bridge to the first non-synthetic triage numbers, and it is deliberately
dull: a flat alert format any SIEM can export with one query, a two-column
ground-truth file, and the same rankers and metrics the synthetic evaluation
uses. See LAB.md for how to produce the inputs.

ALERT FILE: JSON Lines, one alert per line.
    {"id": "...", "entity": "alice@corp.local", "title": "...",
     "severity": "High" | 0.0-1.0, "ioc": 0.0-1.0 (optional),
     "time": "2026-12-01T02:31:00Z" (optional), "incident": "..." (optional)}
  `entity` may be any name form (SID, UPN, DOMAIN\\user, sAMAccountName, host
  name, FQDN, DN); ingest/resolve.py maps it to a graph node and reports what
  it could not.

TRUTH FILE: CSV with header `alert_id,relevance`; relevance 1 = part of the
  attack, 2 = the pivotal step. Alerts not listed are noise.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .alerts.schema import Alert

#: Vendor severity labels -> [0, 1]. Sentinel, Defender, Splunk urgency and
#: Elastic all use some subset of these words.
SEVERITY_WORDS = {"informational": 0.2, "info": 0.2, "low": 0.4, "medium": 0.6,
                  "high": 0.8, "critical": 1.0}


@dataclass
class LoadReport:
    loaded: int = 0
    rejected: list[tuple[int, str]] = None

    def __post_init__(self):
        self.rejected = self.rejected or []


def _severity(v) -> float:
    if isinstance(v, (int, float)):
        f = float(v)
        return f / 100 if f > 1 else f
    word = str(v).strip().lower()
    if word in SEVERITY_WORDS:
        return SEVERITY_WORDS[word]
    return float(word)


def load_alerts(path: str | Path) -> tuple[list[Alert], LoadReport]:
    rep = LoadReport()
    out: list[Alert] = []
    seen: set[str] = set()
    for i, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        if not line.strip():
            continue
        try:
            d = json.loads(line)
            aid = str(d["id"])
            if aid in seen:
                raise ValueError(f"duplicate id {aid}")
            ts = d.get("time")
            out.append(Alert(
                alert_id=aid, entity_id=str(d["entity"]), title=str(d.get("title", "")),
                severity=_severity(d["severity"]),
                ioc_confidence=float(d.get("ioc", 0.0) or 0.0),
                timestamp=datetime.fromisoformat(ts.replace("Z", "+00:00")) if ts else None,
                incident_id=str(d["incident"]) if d.get("incident") else None,
            ))
            seen.add(aid)
            rep.loaded += 1
        except Exception as e:  # a bad line is reported, never silently skipped
            rep.rejected.append((i, f"{type(e).__name__}: {e}"))
    return out, rep


def load_truth(path: str | Path) -> dict[str, float]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return {r["alert_id"].strip(): float(r["relevance"]) for r in csv.DictReader(fh)
                if r.get("alert_id")}


# ---------------------------------------------------------------------------
# Regime filter: exclude over-broad "everyone" principals as attack SOURCES.
#
# WHY. A BadBlood-randomised directory (and some real ones) grant catch-all
# groups like Domain Users control edges (GENERIC_ALL, WRITE_DACL, ...) over
# ordinary objects. Because every authenticated user is transitively a member
# of these groups, every user inherits the group's shortest path to Tier Zero.
# Blast radius then saturates (on the MINILAB BadBlood graph, CV 0.037 with
# 99.9% of principals reaching Tier Zero) and the graph term stops
# discriminating.
#
# Excluding edges whose SOURCE is one of these groups is a standard BloodHound
# attack-path convention: "who can reach X" is not a useful question when the
# answer is "literally everyone". Membership (MEMBER_OF) is kept, so the group
# still exists in the hierarchy; only its outbound CONTROL edges are dropped.
# On MINILAB this drops 133 edges and moves CV 0.037 -> 2.528, reach
# 99.9% -> 13.9%. Report both regimes; the contrast is the finding.
#
# Well-known broad principals (RID suffix or absolute SID):
BROAD_SOURCE_SIDS = frozenset({
    "S-1-1-0",        # Everyone
    "S-1-5-11",       # Authenticated Users
    "S-1-5-7",        # Anonymous Logon
    "S-1-5-32-545",   # BUILTIN\Users
    "S-1-5-32-546",   # BUILTIN\Guests
})
BROAD_SOURCE_RID_SUFFIXES = ("-513", "-515")  # Domain Users, Domain Computers


def is_broad_source(node_id: str) -> bool:
    """True if node_id is a catch-all 'everyone' principal (see above)."""
    s = str(node_id).upper()
    if s in BROAD_SOURCE_SIDS:
        return True
    return s.endswith("-513") or s.endswith("-515")


def exclude_broad_sources(snapshot):
    """Return a copy of snapshot with CONTROL edges from broad 'everyone'
    principals removed (MEMBER_OF edges kept). Returns (new_snapshot, n_dropped).
    Pure post-processing: the importer and scoring code are untouched."""
    import copy as _copy
    from .graph.model import GraphSnapshot

    out = GraphSnapshot(timestamp=snapshot.timestamp)
    for nid in snapshot.node_ids():
        out.add_node(_copy.copy(snapshot.node(nid)))
    dropped = 0
    for src in snapshot.node_ids():
        broad = is_broad_source(src)
        for dst, ea in snapshot.out_edges(src):
            if broad and ea.edge_type.name != "MEMBER_OF":
                dropped += 1
            else:
                out.add_edge(src, dst, ea)
    return out, dropped
