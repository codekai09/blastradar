#!/usr/bin/env python3
"""Diagnostic for the non-monotonic inventory-degradation result.

The claim under investigation: dropping 60% of crown-jewel labels appeared to
IMPROVE ranking quality (nDCG 0.978 vs 0.740 with full labels). That is
backwards, so either there is a real and interesting effect, or the experiment
is broken. This script determines which.
"""

from __future__ import annotations

import statistics

from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality, NoisyLabeledCriticality
from blastradar.eval.metrics import evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS
from blastradar.generate.synth import OrgConfig, generate_org
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import rank_alerts

snapshot = generate_org(OrgConfig())
truth = crown_jewels(LabeledCriticality(), snapshot, threshold=0.5)

print("=" * 78)
print("HYPOTHESIS 1: the drop=0.0 baseline is contaminated by jitter")
print("=" * 78)
print(f"True jewel set (LabeledCriticality, threshold 0.5): {len(truth)}")
for j in sorted(truth):
    print(f"    {truth[j]:.2f}  {j}")

noisy0 = crown_jewels(NoisyLabeledCriticality(drop_rate=0.0, seed=3), snapshot, 0.5)
print(f"\nNoisyLabeled at drop=0.0 yields: {len(noisy0)} jewels")
spurious = set(noisy0) - set(truth)
print(f"    Spurious jewels introduced by jitter alone: {len(spurious)}")
for s in sorted(spurious):
    print(f"      {snapshot.node(s).declared_criticality:.2f} -> {noisy0[s]:.2f}  {s}")

print(
    "\n  DIAGNOSIS: jitter of +/-0.2 pushes nodes declared at 0.3-0.4 above the 0.5\n"
    "  threshold, so the 'no labels dropped' condition is NOT the clean baseline.\n"
    "  It is a DIFFERENT and larger jewel set. The sweep was comparing two things\n"
    "  at once, which is a confounded experiment."
)

print()
print("=" * 78)
print("HYPOTHESIS 2: the gain at 60% drop is a scenario-target coincidence")
print("=" * 78)
s1 = ALL_SCENARIOS[0](snapshot)
attack_entities = {a.entity_id for a in s1.alerts if s1.relevance.get(a.alert_id, 0) > 0}
print(f"S1 attack entities: {sorted(attack_entities)}")

for drop in (0.0, 0.3, 0.6, 0.9):
    j = crown_jewels(NoisyLabeledCriticality(drop_rate=drop, seed=3), snapshot, 0.5)
    idx = build_index(snapshot, j)
    res = evaluate_ranking(
        [s.alert_id for s in rank_alerts(s1.alerts, snapshot, idx)], s1.relevance
    )
    surviving = sorted(j)
    hit = [e for e in attack_entities if e in j]
    print(f"\n  drop={drop:.0%}  jewels={len(j)}  nDCG@10={res.ndcg:.3f}")
    print(f"    surviving: {surviving if len(surviving) <= 6 else surviving[:6] + ['...']}")
    print(f"    attack entity IS a jewel: {hit or 'no'}")

print(
    "\n  DIAGNOSIS: at 60% drop the surviving set collapses onto the exact subgraph\n"
    "  S1's attack traverses, so the scorer is effectively told where the answer is.\n"
    "  This is a single-scenario, single-seed coincidence, not a finding."
)

print()
print("=" * 78)
print("CORRECTED EXPERIMENT: drop only (no jitter), 40 seeds, all scenarios")
print("=" * 78)
print(f"{'drop':>6}  {'mean jewels':>11}  {'mean nDCG@10':>13}  {'stdev':>7}  {'mean ATTFP':>10}")

for drop in (0.0, 0.2, 0.4, 0.6, 0.8, 1.0):
    ndcgs: list[float] = []
    attfps: list[float] = []
    counts: list[int] = []
    for seed in range(40):
        # jitter=0.0 isolates the variable of interest: missing labels only.
        sc_ = NoisyLabeledCriticality(drop_rate=drop, jitter=0.0, seed=seed)
        j = crown_jewels(sc_, snapshot, 0.5)
        counts.append(len(j))
        idx = build_index(snapshot, j)
        for build in ALL_SCENARIOS:
            scen = build(snapshot)
            r = evaluate_ranking(
                [s.alert_id for s in rank_alerts(scen.alerts, snapshot, idx)],
                scen.relevance,
            )
            ndcgs.append(r.ndcg)
            if r.attfp is not None:
                attfps.append(r.attfp)
    print(
        f"{drop:>6.0%}  {statistics.mean(counts):>11.1f}  {statistics.mean(ndcgs):>13.3f}  "
        f"{statistics.pstdev(ndcgs):>7.3f}  {statistics.mean(attfps):>10.1f}"
    )

print(
    "\n  If this curve is monotonically decreasing, the original anomaly was purely\n"
    "  an artifact of (a) jitter contaminating the baseline and (b) a single seed on\n"
    "  a single scenario. Report THIS curve, discard the original."
)
