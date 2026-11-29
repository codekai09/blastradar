#!/usr/bin/env python3
"""Score a REAL alert export against a REAL graph, with your attack as ground truth.

Usage:
    PYTHONPATH=. python3 run_lab.py --graph sharphound.zip --alerts alerts.jsonl \\
        --truth truth.csv [--default-domain CORP.LOCAL] [--netbios CORP.LOCAL=CORP] [--out lab_result.json]

See LAB.md for producing the three inputs. Try the whole flow first with the
sample lab: `python3 make_sample_lab.py ad_sampledata.zip lab_sample/`.

Reports, for every ranker the synthetic evaluation uses: nDCG@10, MRR and
ATTFP (position of the first true positive). Rankers: severity only, severity
+ threat intel, BlastRadar, BlastRadar with the CV gate, and, if the export
carries incident IDs, incident-aware BlastRadar (which the synthetic test did
NOT support offering; this is where that gets checked on real correlation).
"""

from __future__ import annotations

import argparse
import json
import sys

from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.metrics import evaluate_ranking
from blastradar.ingest.bloodhound import load_bloodhound
from blastradar.ingest.resolve import EntityResolver
from blastradar.lab import load_alerts, load_truth, exclude_broad_sources
from blastradar.scoring.adaptive import measure_dispersion, measure_head_tie, rank_alerts_adaptive
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import rank_alerts, rank_severity_only, rank_severity_plus_ioc

BAR = "=" * 78


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--graph", required=True)
    ap.add_argument("--alerts", required=True)
    ap.add_argument("--truth", required=True)
    ap.add_argument("--default-domain")
    ap.add_argument("--netbios", action="append", default=[], help="DNSDOMAIN=NETBIOS, repeatable")
    ap.add_argument("--out", default="lab_result.json")
    ap.add_argument("--exclude-broad-sources", action="store_true",
                    help="Drop control edges from catch-all groups (Domain Users, "
                         "Everyone, Authenticated Users, ...). De-saturates graphs where "
                         "every user reaches Tier Zero. Reports the drop count. See lab.py.")
    a = ap.parse_args(argv)

    g, imp = load_bloodhound(a.graph)
    if a.exclude_broad_sources:
        g, _ndrop = exclude_broad_sources(g)
        print(f"  regime  : excluded {_ndrop} control edges from catch-all 'everyone' "
              f"groups (Domain Users / Computers / Everyone / Authenticated Users)")
    alerts_raw, lrep = load_alerts(a.alerts)
    truth = load_truth(a.truth)
    netbios = dict(x.split("=", 1) for x in a.netbios)
    resolver = EntityResolver(g, netbios=netbios)
    alerts, rrep = resolver.resolve_alerts(alerts_raw, default_domain=a.default_domain)

    print(BAR); print("LAB EVALUATION"); print(BAR)
    print(f"  graph   : {g.n_nodes} nodes, {g.n_edges} edges, {len(imp.jewels)} Tier Zero objects "
          f"({', '.join(imp.domains)})")
    print(f"  alerts  : {lrep.loaded} loaded, {len(lrep.rejected)} rejected")
    for line, why in lrep.rejected[:5]:
        print(f"            line {line}: {why}")
    print(f"  entities: {rrep.summary()}")
    for raw, why in rrep.unresolved[:5]:
        print(f"            unresolved {raw!r}: {why}")
    for raw, cands in rrep.ambiguous[:5]:
        print(f"            ambiguous  {raw!r}: {len(cands)} candidates (pass --default-domain)")
    missing = sorted(set(truth) - {x.alert_id for x in alerts})
    if missing:
        print(f"  WARNING : {len(missing)} truth ids not in the alert file, e.g. {missing[:3]}")
    tp_unres = [x.alert_id for x in alerts if truth.get(x.alert_id, 0) > 0 and not g.has_node(x.entity_id)]
    if tp_unres:
        print(f"  WARNING : {len(tp_unres)} TRUE POSITIVES have unresolved entities; BlastRadar "
              f"cannot score them on the graph: {tp_unres[:5]}")
    n_tp = sum(1 for x in alerts if truth.get(x.alert_id, 0) > 0)
    if n_tp == 0:
        print("  No true positives in the alert file. Nothing to evaluate.")
        return 1

    idx = build_index(g, crown_jewels(LabeledCriticality(), g, threshold=0.5))
    disp = measure_dispersion(alerts, idx)
    print(f"  batch   : CV {disp.cv:.3f} (gate x{disp.gate:.2f}), head-tie share "
          f"{measure_head_tie(alerts, idx):.3f}, {n_tp} true positives among {len(alerts)}")

    rankers = {
        "severity only": [s.alert_id for s in rank_severity_only(alerts)],
        "severity + intel": [s.alert_id for s in rank_severity_plus_ioc(alerts)],
        "BlastRadar": [s.alert_id for s in rank_alerts(alerts, g, idx)],
        "BlastRadar + CV gate": [s.alert_id for s in rank_alerts_adaptive(alerts, g, idx)[0]],
    }
    if any(x.incident_id for x in alerts):
        rankers["BlastRadar incident-aware"] = [
            s.alert_id for s in rank_alerts(alerts, g, idx, incident_aware=True)]

    print(f"\n  {'ranker':<28}{'nDCG@10':>9}{'MRR':>7}{'ATTFP':>7}")
    result = {"alerts": len(alerts), "true_positives": n_tp, "coverage": rrep.coverage,
              "cv": disp.cv, "rankers": {}}
    for name, order in rankers.items():
        m = evaluate_ranking(order, truth)
        result["rankers"][name] = {"ndcg": m.ndcg, "mrr": m.mrr, "attfp": m.attfp}
        print(f"  {name:<28}{m.ndcg:>9.3f}{m.mrr:>7.3f}{str(m.attfp):>7}")

    print("\n  BlastRadar top 10:")
    by = {s.alert_id: s for s in rank_alerts(alerts, g, idx)}
    for i, aid in enumerate(rankers["BlastRadar"][:10], 1):
        s = by[aid]
        mark = "TP" if truth.get(aid, 0) > 0 else "  "
        print(f"   {i:>2} {mark} {s.score:.3f} {s.alert.title[:38]:<38} {s.explanation[:70]}")
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
    print(f"\n  wrote {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
