#!/usr/bin/env python3
"""External validity: run the unchanged pipeline on a real SharpHound collection.

Usage:
    python3 run_external.py path/to/sharphound.zip      (or a directory of JSON)

Tested on the public BloodHound CE Active Directory sample data:
    https://raw.githubusercontent.com/SpecterOps/BloodHound-Docs/main/docs/assets/sample-data/ad_sampledata.zip
(not redistributed in this repository; download it yourself).

WHAT THIS CAN AND CANNOT SHOW. The collection has a real privilege graph but no
alerts and no record of which intrusions happened. So this measures STRUCTURE:
does the graph BlastRadar builds from real collector output have the
properties the synthetic results depend on (dispersion, choke points, where
Tier Zero sits), and does Track 2 find Tier Zero without labels? It does NOT
measure triage quality on real alerts. Any nDCG reported below uses the
synthetic generic scenario on top of the real graph, and says so.
"""

from __future__ import annotations

import statistics
import sys

from blastradar.criticality import select
from blastradar.criticality.base import crown_jewels
from blastradar.criticality.inferred import InferredCriticality
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.mechanism import generic_scenario, principals, reach_fractions
from blastradar.eval.metrics import evaluate_ranking
from blastradar.ingest.bloodhound import load_bloodhound
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import rank_alerts, rank_severity_plus_ioc

BAR = "=" * 78


def dispersion(g, idx):
    xs = [idx.score_for(p) for p in principals(g)]
    m = statistics.mean(xs) if xs else 0.0
    cv = statistics.pstdev(xs) / m if m > 1e-9 else 0.0
    mx = max(xs) if xs else 0.0
    tie = sum(abs(x - mx) < 1e-9 for x in xs) / len(xs) if xs else 0.0
    nz = sum(x > 0 for x in xs) / len(xs) if xs else 0.0
    return cv, tie, nz


def quality(g, truth, jewels, trials=12):
    idx = build_index(g, jewels)
    br, base = [], []
    for t in range(trials):
        alerts, rel = generic_scenario(g, truth, seed=t)
        br.append(evaluate_ranking([s.alert_id for s in rank_alerts(alerts, g, idx)], rel).ndcg)
        base.append(evaluate_ranking([s.alert_id for s in rank_severity_plus_ioc(alerts)], rel).ndcg)
    return statistics.mean(br), statistics.mean(base)


def main(path: str) -> None:
    g, rep = load_bloodhound(path)
    print(BAR)
    print("EXTERNAL GRAPH: SharpHound collection")
    print(BAR)
    print(rep.summary())
    print(f"\n  BlastRadar graph: {g.n_nodes} nodes, {g.n_edges} edges "
          f"(parallel edges collapsed to the cheapest)")
    print("  Blast radius here is a LOWER BOUND: GPO, ADCS, delegation and trust paths")
    print("  are not imported (see 'not imported' above).")

    truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
    idx = build_index(g, truth)
    ps = principals(g)

    print("\n" + BAR)
    print("1. WHERE DOES TIER ZERO SIT?")
    print(BAR)
    reach = reach_fractions(g, set(truth))
    for j, r in sorted(reach.items(), key=lambda kv: (-kv[1], kv[0]))[:10]:
        print(f"    {r * 100:5.1f}% of principals reach  {g.node(j).label}")
    reached_any = sum(1 for p in ps if idx.score_for(p) > 0)
    print(f"\n  principals with ANY path to Tier Zero: {reached_any} of {len(ps)} "
          f"({reached_any / len(ps) * 100:.1f}%)")
    cv, tie, nz = dispersion(g, idx)
    print(f"  blast-score CV {cv:.3f}   top-tie share {tie * 100:.1f}%   nonzero {nz * 100:.1f}%")
    print("  Synthetic reference: the graph term earns its weight above CV ~1.4 on the")
    print("  tiered sweep; whether that threshold transfers to real AD is untested.")

    print("\n" + BAR)
    print("2. CHOKE POINTS (share of principals' cheapest Tier Zero paths crossing)")
    print(BAR)
    chokes = sorted(((idx.choke_for(n.node_id), n.node_id) for n in g.nodes()), reverse=True)
    for c, nid in chokes[:8]:
        if c <= 0:
            break
        print(f"    {c * 100:5.1f}%  {g.node(nid).label}")

    print("\n" + BAR)
    print("3. MOST EXPOSED PRINCIPALS, WITH THE PATH")
    print(BAR)
    top = sorted(ps, key=lambda p: (-idx.score_for(p), p))[:5]
    for p in top:
        hit = idx.nearest_jewel.get(p)
        path = " -> ".join(g.node(x).label for x in hit[1]) if hit else "(none)"
        print(f"    {idx.score_for(p):.3f}  {g.node(p).label}\n           {path}")

    print("\n" + BAR)
    print("4. TRACK 2: DOES INFERENCE FIND TIER ZERO WITHOUT LABELS?")
    print(BAR)
    sc = InferredCriticality(seed=0)
    scores = sc.score(g)
    inferred = select.default_jewels(sc, scores)
    hit = set(inferred) & set(truth)
    n_prot = sum(1 for t in sc.traces.values() if t.protection > 0)
    print(f"  nodes with protection signal > 0: {n_prot} of {g.n_nodes} "
          f"(SharpHound collects no MFA/PIM/conditional-access data)")
    print(f"  inferred jewels: {len(inferred)};  of which Tier Zero: {len(hit)} of {len(truth)}")
    ranked = sorted(scores, key=lambda k: (-scores[k], k))
    top_k = ranked[:len(truth)]
    print(f"  Tier Zero among the top-{len(truth)} inferred nodes: "
          f"{len(set(top_k) & set(truth))} of {len(truth)}")
    for k in ranked[:6]:
        mark = "TIER-0" if k in truth else "      "
        print(f"    {scores[k]:.3f} {mark} {g.node(k).label:<34} {sc.traces[k].explain()}")

    print("\n" + BAR)
    print("5. RANKING ON THE REAL GRAPH (SYNTHETIC ALERTS: generic scenario)")
    print(BAR)
    lab, base = quality(g, truth, truth)
    inf, _ = quality(g, truth, inferred)
    print(f"  nDCG@10  labelled Tier Zero {lab:.3f}   inferred {inf:.3f}   severity+IOC {base:.3f}")
    print("  The attacker is the most exposed principal by construction (favourable");
    print("  scenario). Read this as 'the method runs and behaves on real structure',")
    print("  not as a triage result.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
