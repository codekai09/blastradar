#!/usr/bin/env python3
"""Review item 4: are the invented edge costs load-bearing?

Every exploitation cost in graph/edges.py (reset-password 1.0, RDP 2.0, PIM 3.0,
MFA surcharge 2.0, ...) is a prior. Fusion weights were already stress-tested
(eval/sensitivity.py); edge costs never were. This does the same for them.

PROCEDURE (fixed before the first run):
  Arm A, COSTS: 200 samples. Each sample multiplies every non-zero BASE_COST and
    each control surcharge by an independent factor drawn from U(0.5, 1.5),
    regenerates the org (costs are baked into edge weights at build time) and
    re-ranks S1-S5 on org 1337 with 5 noise seeds each. Zero-cost edges
    (membership, role, runs-as) stay zero: a multiplicative perturbation cannot
    move them, which is a stated limit of this test.
  Arm B, DECAY: 200 samples of the decay constant from U(0.225, 0.675) (x0.5-1.5).
  Against the default costs, report Kendall tau of each ranking, top-1
  agreement, and mean nDCG with its 5th-95th percentile band.

PRE-REGISTERED RULE: edge costs are "not load-bearing for the head of the queue"
iff top-1 agreement >= 80% AND mean nDCG under perturbation is within 0.03 of
the default. Otherwise they are load-bearing and must be elicited or learned.
"""

from __future__ import annotations

import random
import statistics

import blastradar.graph.edges as E
from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.metrics import evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS
from blastradar.generate.synth import OrgConfig, generate_org
from blastradar.scoring.blast import DECAY, build_index
from blastradar.scoring.fusion import rank_alerts
from run_review_experiments import kendall

BAR = "=" * 78
N = 200
NOISE = tuple(range(5))
SURCHARGES = ("MFA_SURCHARGE", "PIM_APPROVAL_SURCHARGE", "CONDITIONAL_ACCESS_SURCHARGE")


def rankings(decay=DECAY):
    g = generate_org(OrgConfig())
    idx = build_index(g, crown_jewels(LabeledCriticality(), g, threshold=0.5), decay=decay)
    out = {}
    for build in ALL_SCENARIOS:
        for ns in NOISE:
            sc = build(g, seed=1000 + ns)
            out[(sc.name, ns)] = ([s.alert_id for s in rank_alerts(sc.alerts, g, idx)], sc.relevance)
    return out


def summarise(label, default, samples):
    taus, top1, nd = [], [], []
    for smp in samples:
        for k, (order, rel) in smp.items():
            d = default[k][0]
            taus.append(kendall(order, d))
            top1.append(order[0] == d[0])
        nd.append(statistics.mean(evaluate_ranking(o, r).ndcg for o, r in smp.values()))
    base = statistics.mean(evaluate_ranking(o, r).ndcg for o, r in default.values())
    nd.sort()
    agree = sum(top1) / len(top1)
    print(f"\n  {label}")
    print(f"    Kendall tau vs default: mean {statistics.mean(taus):.3f}, "
          f"5th pct {sorted(taus)[len(taus) // 20]:.3f}")
    print(f"    top-1 agreement       : {agree * 100:.0f}%")
    print(f"    mean nDCG             : default {base:.3f}; perturbed {statistics.mean(nd):.3f} "
          f"[5th {nd[len(nd) // 20]:.3f}, 95th {nd[-len(nd) // 20 - 1]:.3f}]")
    ok = agree >= 0.80 and abs(statistics.mean(nd) - base) <= 0.03
    print(f"    VERDICT: {'NOT load-bearing for the head of the queue' if ok else 'LOAD-BEARING'}")
    return ok


def main() -> None:
    print(BAR)
    print(f"EDGE-COST SENSITIVITY ({N} samples per arm; S1-S5 x 5 noise seeds each)")
    print(BAR)
    default = rankings()
    base_costs = dict(E.BASE_COST)
    base_sur = {s: getattr(E, s) for s in SURCHARGES}
    rng = random.Random(42)
    a = []
    try:
        for _ in range(N):
            for k, v in base_costs.items():
                E.BASE_COST[k] = v * rng.uniform(0.5, 1.5)
            for s, v in base_sur.items():
                setattr(E, s, v * rng.uniform(0.5, 1.5))
            a.append(rankings())
    finally:
        E.BASE_COST.update(base_costs)
        for s, v in base_sur.items():
            setattr(E, s, v)
    assert rankings() == default, "costs were not restored"
    summarise("Arm A: every edge cost and control surcharge x U(0.5, 1.5)", default, a)
    b = [rankings(decay=DECAY * rng.uniform(0.5, 1.5)) for _ in range(N)]
    summarise(f"Arm B: decay constant x U(0.5, 1.5) around {DECAY}", default, b)


if __name__ == "__main__":
    main()
