#!/usr/bin/env python3
"""Build truth.csv from your ATTACK LOG, not from the ranking.

Usage:
    PYTHONPATH=. python3 make_truth.py --graph sharphound.zip --alerts lab/alerts.jsonl \\
        --attack-log attack_log.csv --out lab/truth.csv [--default-domain LAB.LOCAL]

attack_log.csv, written while you run the attack, one row per step:
    start,end,entity,relevance
    2026-12-05T14:02:00,2026-12-05T14:10:00,LAB\\jdoe,1
    2026-12-05T14:31:00,2026-12-05T14:35:00,DC01,2
Times are compared as written (use the same clock and timezone as the alerts).
An alert is marked when its time falls in a step's window AND its entity
resolves to the same graph node as the step's entity. Everything it marked is
printed: review it, fix the log if a step was missed, then run run_lab.py and
do not touch truth.csv again.
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime

from blastradar.ingest.bloodhound import load_bloodhound
from blastradar.ingest.resolve import EntityResolver
from blastradar.lab import load_alerts


def ts(s: str) -> datetime:
    return datetime.fromisoformat(s.strip().replace("Z", "+00:00")).replace(tzinfo=None)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--graph", required=True)
    ap.add_argument("--alerts", required=True)
    ap.add_argument("--attack-log", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--default-domain")
    a = ap.parse_args()
    g, _ = load_bloodhound(a.graph)
    r = EntityResolver(g)
    alerts, _ = load_alerts(a.alerts)
    with open(a.attack_log, newline="", encoding="utf-8-sig") as fh:
        steps = list(csv.DictReader(fh))
    truth: dict[str, float] = {}
    for i, s in enumerate(steps, 1):
        node = r.resolve(s["entity"], a.default_domain).node_id
        if node is None:
            print(f"  step {i}: entity {s['entity']!r} does not resolve; fix the attack log")
            continue
        lo, hi = ts(s["start"]), ts(s["end"])
        hits = [x for x in alerts if x.timestamp and lo <= x.timestamp.replace(tzinfo=None) <= hi
                and r.resolve(x.entity_id, a.default_domain).node_id == node]
        for x in hits:
            truth[x.alert_id] = max(truth.get(x.alert_id, 0), float(s.get("relevance") or 1))
        print(f"  step {i} ({s['entity']}, {s['start']} to {s['end']}): {len(hits)} alerts")
        for x in hits[:10]:
            print(f"      {x.alert_id}  {x.timestamp}  {x.title}")
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write("alert_id,relevance\n")
        for k, v in sorted(truth.items()):
            fh.write(f"{k},{v:g}\n")
    print(f"wrote {len(truth)} true positives to {a.out}. Review them before running run_lab.py.")


if __name__ == "__main__":
    main()
