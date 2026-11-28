#!/usr/bin/env python3
"""Review item 3: gate the blast term on head-tie share instead of CV.

PROCEDURE (fixed before the first run):
  1. CALIBRATE on the tiered reachability sweep (the CV gate's training set):
     at each grant level, 12 generic-scenario batches; record batch head-tie
     share, batch CV and fixed-weight nDCG. The CV gate's thresholds (0.90,
     1.80) sit at certain quality levels on this sweep; read those levels off
     by interpolation, then set TIE_HI / TIE_LO where head-tie share gives the
     same quality levels. Nothing else is tuned.
  2. EVALUATE out of sample on S1-S5 x 10 org seeds x 20 noise seeds (1,000
     runs): fixed weights, CV gate, tie gate, severity + IOC.

PRE-REGISTERED RULE: make the tie gate the default iff its mean nDCG over the
1,000 runs is >= the CV gate's AND no scenario's mean is lower than the CV
gate's by more than 0.03. Otherwise keep CV.
"""

from __future__ import annotations

import random
import statistics

from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.mechanism import generic_scenario
from blastradar.eval.metrics import evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS
from blastradar.generate.synth import OrgConfig, generate_org
from blastradar.graph.edges import EdgeAttributes, EdgeType
from blastradar.graph.model import Node, NodeType
from blastradar.scoring import adaptive
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import rank_alerts, rank_severity_plus_ioc

BAR = "=" * 78
GRANTS = (0.0, 0.02, 0.05, 0.10, 0.20, 0.35, 0.50, 0.75, 1.0)


def sweep_org(p: float, seed: int = 1337):
    """Same construction as run_reachability_sweep.build_with_reachability."""
    g = generate_org(OrgConfig(seed=seed))
    rng = random.Random(seed + 7)
    g.add_node(Node("grp-broad-access", NodeType.GROUP, "Broad Access Group"))
    g.add_edge("grp-broad-access", "grp-domain-admins", EdgeAttributes(EdgeType.MEMBER_OF))
    for n in [n.node_id for n in g.nodes() if n.node_type == NodeType.USER]:
        if rng.random() < p:
            g.add_edge(n, "grp-broad-access", EdgeAttributes(EdgeType.MEMBER_OF))
    return g


def interp(points, x):
    """Linear interpolation of y at x over (x, y) points sorted by x."""
    pts = sorted(points)
    if x <= pts[0][0]:
        return pts[0][1]
    for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
        if x0 <= x <= x1:
            return y0 + (y1 - y0) * (x - x0) / (x1 - x0) if x1 > x0 else y0
    return pts[-1][1]


def calibrate():
    print(BAR)
    print("1. CALIBRATION on the tiered sweep (training set)")
    print(BAR)
    rows = []
    print(f"  {'grant':>6}{'batch CV':>10}{'head tie':>10}{'nDCG':>8}")
    for p in GRANTS:
        g = sweep_org(p)
        truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
        idx = build_index(g, truth)
        cvs, ties, nds = [], [], []
        for t in range(12):
            alerts, rel = generic_scenario(g, truth, seed=t)
            cvs.append(adaptive.measure_dispersion(alerts, idx).cv)
            ties.append(adaptive.measure_head_tie(alerts, idx))
            nds.append(evaluate_ranking([s.alert_id for s in rank_alerts(alerts, g, idx)], rel).ndcg)
        rows.append((statistics.mean(cvs), statistics.mean(ties), statistics.mean(nds)))
        print(f"  {p:>6.2f}{rows[-1][0]:>10.3f}{rows[-1][1]:>10.3f}{rows[-1][2]:>8.3f}")
    q_lo = interp([(c, n) for c, _, n in rows], adaptive.CV_FLOOR)
    q_hi = interp([(c, n) for c, _, n in rows], adaptive.CV_CEILING)
    # tie -> quality is decreasing; invert by interpolating tie as a function of quality
    tie_at = lambda q: interp([(n, t) for _, t, n in rows], q)
    tie_hi, tie_lo = tie_at(q_lo), tie_at(q_hi)
    print(f"\n  CV gate thresholds sit at nDCG {q_lo:.3f} (floor) and {q_hi:.3f} (ceiling).")
    print(f"  Head-tie share at the same quality: TIE_HI = {tie_hi:.4f}, TIE_LO = {tie_lo:.4f}")
    return tie_lo, tie_hi


def evaluate(tie_lo, tie_hi):
    print("\n" + BAR)
    print("2. HELD-OUT EVALUATION: S1-S5 x 10 orgs x 20 noise draws")
    print(BAR)
    res = {}
    for org in range(1337, 1347):
        g = generate_org(OrgConfig(seed=org))
        idx = build_index(g, crown_jewels(LabeledCriticality(), g, threshold=0.5))
        for build in ALL_SCENARIOS:
            for ns in range(20):
                sc = build(g, seed=1000 + ns)
                ev = lambda order: evaluate_ranking(order, sc.relevance).ndcg
                fixed = ev([s.alert_id for s in rank_alerts(sc.alerts, g, idx)])
                cv = ev([s.alert_id for s in adaptive.rank_alerts_adaptive(sc.alerts, g, idx)[0]])
                saved = adaptive.TIE_LO, adaptive.TIE_HI
                adaptive.TIE_LO, adaptive.TIE_HI = tie_lo, tie_hi
                try:
                    tie = ev([s.alert_id for s in adaptive.rank_alerts_adaptive(
                        sc.alerts, g, idx, statistic="tie")[0]])
                finally:
                    adaptive.TIE_LO, adaptive.TIE_HI = saved
                si = ev([s.alert_id for s in rank_severity_plus_ioc(sc.alerts)])
                res.setdefault(sc.name, []).append((fixed, cv, tie, si))
    print(f"  {'scenario':<22}{'fixed':>8}{'CV gate':>9}{'tie gate':>10}{'sev+IOC':>9}")
    for n, v in res.items():
        m = [statistics.mean(x[i] for x in v) for i in range(4)]
        print(f"  {n:<22}" + "".join(f"{x:>9.3f}" for x in m))
    allv = [x for v in res.values() for x in v]
    m = [statistics.mean(x[i] for x in allv) for i in range(4)]
    print(f"  {'MEAN':<22}" + "".join(f"{x:>9.3f}" for x in m))
    worst = min(statistics.mean(x[2] for x in v) - statistics.mean(x[1] for x in v) for v in res.values())
    print("\n" + BAR)
    print("VERDICT (pre-registered)")
    print(BAR)
    print(f"  tie gate {m[2]:.3f} vs CV gate {m[1]:.3f}; worst scenario vs CV {worst:+.3f} (need >= -0.03)")
    ok = m[2] >= m[1] and worst >= -0.03
    print("  ADOPT the tie gate as default." if ok else "  KEEP the CV gate.")
    return ok


if __name__ == "__main__":
    lo, hi = calibrate()
    evaluate(lo, hi)
