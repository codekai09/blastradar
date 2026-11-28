#!/usr/bin/env python3
"""Convert Hayabusa output into the lab alert format, plus a review sheet.

Usage:
    PYTHONPATH=. python3 hayabusa_to_lab.py timeline.jsonl lab/ [--min-level low]

Writes lab/alerts.jsonl (input to run_lab.py) and lab/review.csv (every alert
with time, computer, entity and rule, for building the truth file with
make_truth.py or by hand). Accepts CSV or JSONL from any Hayabusa version.
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from blastradar.ingest.hayabusa import convert


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("timeline")
    ap.add_argument("out_dir")
    ap.add_argument("--min-level", default="low",
                    choices=["informational", "low", "medium", "high", "critical"])
    a = ap.parse_args()
    alerts, rep = convert(a.timeline, a.min_level)
    out = Path(a.out_dir); out.mkdir(parents=True, exist_ok=True)
    with open(out / "alerts.jsonl", "w", encoding="utf-8") as fh:
        for x in alerts:
            fh.write(json.dumps({k: v for k, v in x.items() if k not in ("computer", "event_id")}) + "\n")
    with open(out / "review.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "time", "computer", "entity", "severity", "event_id", "title"])
        for x in alerts:
            w.writerow([x["id"], x["time"], x["computer"], x["entity"], x["severity"], x["event_id"], x["title"]])
    print(f"wrote {len(alerts)} alerts to {out / 'alerts.jsonl'} and {out / 'review.csv'}")
    for k, v in rep.most_common():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
