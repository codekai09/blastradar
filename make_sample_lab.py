#!/usr/bin/env python3
"""Make a SAMPLE lab (alerts.jsonl + truth.csv) on a real SharpHound graph.

The graph is real; the ALERTS ARE SYNTHETIC. This exists to exercise run_lab.py
end to end (name forms, severity words, IPs, incidents) before you have a lab.
Its numbers are not a result.

Usage: PYTHONPATH=. python3 make_sample_lab.py ad_sampledata.zip lab_sample/
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.graph.model import NodeType
from blastradar.ingest.bloodhound import load_bloodhound
from blastradar.scoring.blast import build_index

TITLES = ["Suspicious PowerShell execution", "Anomalous sign-in location", "Multiple failed logons",
          "Unusual process tree", "LSASS access attempt", "Rare service installation"]
WORDS = ["Low", "Medium", "Medium", "High", "High"]


def name_form(g, nid, rng):
    n, t = g.node(nid), g.node(nid).tags
    dom = t.get("domain", "")
    forms = [nid, n.label]
    if t.get("sam"):
        forms += [t["sam"], f"{dom.split('.')[0]}\\{t['sam']}"]
    if n.node_type == NodeType.DEVICE:
        forms.append(n.label.split(".")[0])
    return rng.choice(forms)


def main(graph: str, out_dir: str, seed: int = 7) -> None:
    rng = random.Random(seed)
    g, _ = load_bloodhound(graph)
    idx = build_index(g, crown_jewels(LabeledCriticality(), g, threshold=0.5))
    users = [n.node_id for n in g.nodes() if n.node_type in (NodeType.USER, NodeType.SERVICE_ACCOUNT)]
    hosts = [n.node_id for n in g.nodes() if n.node_type == NodeType.DEVICE]
    find = lambda label: next(n.node_id for n in g.nodes() if n.label == label)
    victim = sorted((u for u in users if idx.score_for(u) == 0), key=lambda u: g.node(u).label)[3]
    chain = [
        ("atk-1", victim, "Phishing payload executed", "Medium", 0.5, 1.0),
        ("atk-2", find("ALICE@PHANTOM.CORP"), "Shadow credentials written", "High", 0.4, 1.0),
        ("atk-3", find("SUBDAS@PHANTOM.CORP"), "Privileged group membership change", "Medium", 0.3, 2.0),
        ("atk-4", find("DC01.PHANTOM.CORP"), "Directory replication (DCSync) from non-DC", "High", 0.6, 1.0),
    ]
    lines, truth = [], []
    for i in range(300):
        ent = rng.choice(users + hosts)
        entity = f"10.0.{rng.randrange(255)}.{rng.randrange(1, 255)}" if rng.random() < 0.05 else name_form(g, ent, rng)
        lines.append({"id": f"n-{i:04d}", "entity": entity, "title": rng.choice(TITLES),
                      "severity": rng.choice(WORDS), "ioc": round(rng.uniform(0, 0.5), 2),
                      "incident": f"inc-n{i // 2}"})
    for aid, ent, title, sev, ioc, rel in chain:
        lines.append({"id": aid, "entity": name_form(g, ent, rng), "title": title, "severity": sev,
                      "ioc": ioc, "incident": "inc-attack" if aid != "atk-1" else "inc-phish"})
        truth.append((aid, rel))
    rng.shuffle(lines)
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    (out / "alerts.jsonl").write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    (out / "truth.csv").write_text("alert_id,relevance\n" + "".join(f"{a},{r}\n" for a, r in truth), encoding="utf-8")
    print(f"wrote {out}/alerts.jsonl ({len(lines)} alerts, {len(truth)} true positives) and truth.csv")
    print("These alerts are SYNTHETIC. Use the sample to check the plumbing, not as a result.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
