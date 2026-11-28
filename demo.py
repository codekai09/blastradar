#!/usr/bin/env python3
"""Build the BlastRadar demo page: one self-contained HTML file, no network.

Usage:
    python3 demo.py                              synthetic scenarios only
    python3 demo.py --bloodhound sample.zip      also the real-AD section
    python3 demo.py --out path/to/demo.html

Every number on the page is computed here, from the same code the evaluation
scripts run, at build time. The only hand-entered content is the findings
ledger, and each of its rows names the script that produces the figure.

The page re-ranks the queue in the browser when the weights move. On load it
checks that its own ranking at the default weights matches the Python ranking
alert for alert, and says so on the page if it does not.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

from blastradar.criticality import select
from blastradar.criticality.base import crown_jewels
from blastradar.criticality.inferred import InferredCriticality
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.mechanism import principals, reach_fractions
from blastradar.eval.metrics import evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS
from blastradar.generate.synth import OrgConfig, generate_org
from blastradar.scoring.blast import DECAY, build_index
from blastradar.scoring.fusion import (DEFAULT_WEIGHTS, rank_alerts, rank_severity_only,
                                       rank_severity_plus_ioc)

HERE = Path(__file__).parent
TEMPLATE = HERE / "demo" / "template.html"

#: (status, claim, figure, source). Status is one of live / overturned / open.
FINDINGS = [
    ("overturned", "No losses against a stock SIEM queue",
     "S5 loses in 155 of 200 re-randomised runs (−0.112 nDCG); the original tie was one lucky draw",
     "run_review_experiments.py"),
    ("live", "S1 win is robust", "196 of 200 runs, +0.533 nDCG [95% CI +0.501, +0.565]",
     "run_review_experiments.py"),
    ("live", "Severity + threat intel still beats BlastRadar on mean nDCG",
     "0.483 vs 0.311 over 1,000 runs", "run_review_experiments.py"),
    ("live", "The advantage grows with queue size",
     "3,000-alert queue, first real alert: severity #1,094 · sev+intel #83 · BlastRadar #1.6",
     "run_review_experiments.py"),
    ("open", "Initial access on a low-privilege user is buried",
     "S1 phish ranks ~38; top 10 in 133/200 runs only if the SIEM correlates the chain",
     "run_review_experiments.py"),
    ("live", "Head of the queue is stable under reweighting; deep order is not",
     "top-1 agreement 86%, mean Kendall tau 0.739", "run_evaluation.py"),
    ("live", "Blast-score dispersion tracks ranking quality on the right limb",
     "r = +0.996 (tiered sweep)", "run_reachability_sweep.py"),
    ("live", "Inverted-U observed directly within one family",
     "siloed + leak: 0.548 → 0.960 → 0.306", "run_left_limb.py"),
    ("live", "Top-score tie share predicts ranking quality better than CV",
     "pooled r −0.898 vs +0.832 on fresh seeds (pre-registered)", "run_review_experiments.py"),
    ("overturned", "Top-score tie share makes a better runtime gate than CV",
     "tie gate 0.312 vs CV gate 0.341 over 1,000 runs", "run_tie_gate.py"),
    ("live", "Edge costs are not load-bearing for the head of the queue",
     "every cost ±50%: top-1 unchanged in 95% of samples", "run_edge_cost_sensitivity.py"),
    ("overturned", "SIEM incident grouping fixes the early-stage blind spot",
     "phish 38 → 20, but mean nDCG 0.311 → 0.286 at realistic correlation", "run_incident_scoring.py"),
    ("live", "On real AD with ADCS, the graph term becomes uninformative",
     "ESC1: 64 of 99 principals reach Tier Zero, CV 0.795 (below gate floor)", "run_external.py"),
    ("overturned", "Sign-flip test supports the inverted-U",
     "105 orgs: rho −0.067, not confirmed; instrument degenerate", "run_signflip_extended.py"),
    ("live", "Protection is the load-bearing Track 2 signal end-to-end",
     "−0.235 nDCG when removed", "run_exclusivity_e2e.py"),
    ("open", "Exclusivity earns its place end-to-end",
     "−0.008 when removed: inert", "run_exclusivity_e2e.py"),
    ("open", "Inferred criticality matches labels beyond one org",
     "0.340 vs 0.514 labelled over 40 orgs", "run_jewel_selection.py"),
    ("live", "Velocity separates escalation from bursty churn after cohort adjustment",
     "2.35× → 10.23×, zero false leads", "run_robustness.py"),
    ("overturned", "Dropping crown-jewel labels improves ranking",
     "two stacked confounds", "diagnose_degradation.py"),
]


def path_of(g, idx, entity: str):
    hit = idx.nearest_jewel.get(entity)
    if not hit:
        return None
    jewel, nodes = hit
    steps = []
    for a, b in zip(nodes, nodes[1:]):
        e = g.edge_attrs(a, b)
        flags = [f for f, on in (("MFA", e.mfa_required), ("approval", e.approval_required),
                                 ("CA", e.conditional_access), ("stale cred", e.is_stale)) if on]
        steps.append({"type": e.edge_type.value.lower().replace("_", " "),
                      "cost": round(e.cost(), 3), "flags": flags})
    return {
        "nodes": [{"id": n, "label": g.node(n).label, "kind": g.node(n).node_type.value.lower()}
                  for n in nodes],
        "steps": steps,
        "jewel": g.node(jewel).label,
        "cost": round(idx.cost_to_jewel.get(entity, 0.0), 3),
    }


def synthetic():
    g = generate_org(OrgConfig())
    truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
    idx = build_index(g, truth)
    out = []
    for build in ALL_SCENARIOS:
        sc = build(g)
        ranked = rank_alerts(sc.alerts, g, idx)
        by_id = {s.alert_id: s for s in ranked}
        alerts = []
        for a in sc.alerts:
            s = by_id[a.alert_id]
            alerts.append({
                "id": a.alert_id, "title": a.title, "entity": a.entity_id,
                "label": g.node(a.entity_id).label if g.has_node(a.entity_id) else a.entity_id,
                "rel": sc.relevance.get(a.alert_id, 0.0),
                "c": {k: round(v, 6) for k, v in s.components.items()},
                "why": s.explanation, "path": path_of(g, idx, a.entity_id),
            })
        orders = {
            "severity": [s.alert_id for s in rank_severity_only(sc.alerts)],
            "sevioc": [s.alert_id for s in rank_severity_plus_ioc(sc.alerts)],
            "python": [s.alert_id for s in ranked],
        }
        metrics = {k: evaluate_ranking(v, sc.relevance) for k, v in orders.items()}
        out.append({
            "name": sc.name, "description": sc.description, "expectation": sc.expectation,
            "alerts": alerts, "orders": orders,
            "metrics": {k: {"ndcg": round(m.ndcg, 3), "attfp": m.attfp} for k, m in metrics.items()},
        })
    return {
        "org": {"nodes": g.n_nodes, "edges": g.n_edges,
                "jewels": sorted(g.node(j).label for j in truth)},
        "scenarios": out,
    }


def external(path: str):
    from blastradar.ingest.bloodhound import load_bloodhound

    g, rep = load_bloodhound(path)
    truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
    idx = build_index(g, truth)
    ps = principals(g)
    reach = reach_fractions(g, set(truth))
    sc = InferredCriticality(seed=0)
    scores = sc.score(g)
    inferred = select.default_jewels(sc, scores)
    top = sorted(ps, key=lambda p: (-idx.score_for(p), p))[:6]
    chokes = sorted(((idx.choke_for(n.node_id), n.node_id) for n in g.nodes()), reverse=True)
    return {
        "source": Path(path).name,
        "domains": rep.domains,
        "nodes": g.n_nodes, "edges": g.n_edges,
        "principals": len(ps),
        "reaching": sum(1 for p in ps if idx.score_for(p) > 0),
        "jewels": len(truth),
        "not_imported": [f"{k} ({v})" for k, v in rep.skipped.most_common()],
        "reach": [{"label": g.node(j).label, "share": round(r, 4)}
                  for j, r in sorted(reach.items(), key=lambda kv: (-kv[1], kv[0]))],
        "exposed": [{"label": g.node(p).label, "score": round(idx.score_for(p), 3),
                     "path": path_of(g, idx, p)} for p in top],
        "chokes": [{"label": g.node(n).label, "share": round(c, 4)} for c, n in chokes[:6] if c > 0],
        "inferred": {"count": len(inferred), "tier0": len(set(inferred) & set(truth)),
                     "labels": sorted(g.node(k).label for k in inferred)},
    }


def build(bloodhound: str | None, out: Path) -> Path:
    w = DEFAULT_WEIGHTS
    data = {
        "built": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "weights": {"severity": w.severity, "blast": w.blast_radius,
                    "ioc": w.ioc_confidence, "choke": w.choke_point_bonus},
        "decay": DECAY,
        "synthetic": synthetic(),
        "findings": [dict(zip(("status", "claim", "figure", "source"), f)) for f in FINDINGS],
        "external": external(bloodhound) if bloodhound else None,
    }
    # "</" cannot appear inside a <script> block; escape it so no label in the
    # data can close the tag early.
    blob = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    html = TEMPLATE.read_text(encoding="utf-8").replace("/*__DATA__*/null", blob)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bloodhound", help="SharpHound zip or directory for the real-AD section")
    ap.add_argument("--out", default=str(HERE / "demo" / "blastradar_demo.html"))
    args = ap.parse_args()
    print(f"wrote {build(args.bloodhound, Path(args.out))}")
