#!/usr/bin/env python3
"""
Verification of the proposed mechanism behind two counterintuitive results.

OBSERVATIONS TO EXPLAIN

  A. Dropping crown-jewel labels IMPROVED mean nDCG (0.324 with 6 labelled
     jewels, rising monotonically to 0.481 with none).
  B. INFERRED criticality (3 jewels) beat LABELLED criticality (6 jewels)
     end-to-end, 0.493 vs 0.324 mean nDCG.

Both point the same way, and the naive reading ("labels hurt") is absurd. The
proposed mechanism is different and testable:

  HYPOTHESIS: blast-radius discrimination collapses when a crown jewel is
  BROADLY REACHABLE. If half the organisation can reach an asset, then half the
  organisation gets a high blast score, the score stops separating anything, and
  the fused ranking degenerates toward severity+IOC while adding noise.

  Under this hypothesis it is not the NUMBER of jewels that matters but their
  REACHABILITY PROFILE. The labelled set contains res-source-code, readable by
  all of engineering. That single broadly-reachable jewel would flatten the
  score distribution across a large fraction of the estate.

THREE TESTS

  T1. Correlate jewel-set reachability against resulting nDCG across many
      random jewel sets. Hypothesis predicts a negative correlation.
  T2. Remove ONLY the broadly-reachable jewel from the labelled set. Hypothesis
      predicts most of the gap closes.
  T3. Apply an exclusivity adjustment (down-weight jewels by how reachable they
      are) to the FULL labelled set. If the hypothesis is right this recovers
      the performance without discarding any labels, which makes it a fix
      rather than an observation.
"""

from __future__ import annotations

import random
import statistics
from collections import deque

from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.metrics import evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS
from blastradar.generate.synth import OrgConfig, generate_org
from blastradar.graph.model import NodeType
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import rank_alerts

BAR = "=" * 78
snapshot = generate_org(OrgConfig())
truth = crown_jewels(LabeledCriticality(), snapshot, threshold=0.5)

principals = [
    n.node_id
    for n in snapshot.nodes()
    if n.node_type in (NodeType.USER, NodeType.SERVICE_ACCOUNT)
]


def reach_fraction(target: str) -> float:
    """Fraction of principals that can reach `target` by any path."""
    hits = 0
    for p in principals:
        seen = {p}
        q = deque([p])
        found = False
        while q and not found:
            cur = q.popleft()
            for dst, _ in snapshot.out_edges(cur):
                if dst == target:
                    found = True
                    break
                if dst not in seen:
                    seen.add(dst)
                    q.append(dst)
        hits += 1 if found else 0
    return hits / max(1, len(principals))


def mean_ndcg(jewels: dict[str, float]) -> tuple[float, float]:
    idx = build_index(snapshot, jewels)
    ndcgs, attfps = [], []
    for build in ALL_SCENARIOS:
        sc = build(snapshot)
        r = evaluate_ranking(
            [s.alert_id for s in rank_alerts(sc.alerts, snapshot, idx)], sc.relevance
        )
        ndcgs.append(r.ndcg)
        if r.attfp:
            attfps.append(r.attfp)
    return statistics.mean(ndcgs), statistics.mean(attfps)


print(BAR)
print("REACHABILITY OF EACH LABELLED CROWN JEWEL")
print(BAR)
reach = {j: reach_fraction(j) for j in truth}
for j, r in sorted(reach.items(), key=lambda kv: -kv[1]):
    flag = "  <-- BROADLY REACHABLE" if r > 0.25 else ""
    print(f"  {r * 100:5.1f}% of principals can reach  {snapshot.node(j).label}{flag}")

# ---------------------------------------------------------------------------
print()
print(BAR)
print("T1. CORRELATION: jewel-set reachability vs ranking quality")
print(BAR)
rng = random.Random(4)
candidates = list(truth)
samples = []
for _ in range(60):
    k = rng.randint(1, len(candidates))
    subset = rng.sample(candidates, k)
    js = {j: truth[j] for j in subset}
    # Set reachability: union coverage, not the mean, because one broadly
    # reachable jewel is enough to flatten the whole distribution.
    cover = max(reach[j] for j in subset)
    nd, _ = mean_ndcg(js)
    samples.append((cover, nd))

xs = [s[0] for s in samples]
ys = [s[1] for s in samples]
mx, my = statistics.mean(xs), statistics.mean(ys)
num = sum((x - mx) * (y - my) for x, y in samples)
den = (sum((x - mx) ** 2 for x in xs) ** 0.5) * (sum((y - my) ** 2 for y in ys) ** 0.5)
r_pearson = num / den if den else 0.0

print(f"  60 random jewel subsets drawn from the labelled set.")
print(f"  Pearson r (max jewel reachability vs mean nDCG@10) = {r_pearson:+.3f}")
print(
    f"  {'PREDICTION HELD' if r_pearson < -0.3 else 'PREDICTION FAILED'}: "
    f"hypothesis predicts a clear negative correlation."
)

buckets: dict[str, list[float]] = {"low (<10%)": [], "mid (10-30%)": [], "high (>30%)": []}
for cover, nd in samples:
    key = "low (<10%)" if cover < 0.10 else "mid (10-30%)" if cover < 0.30 else "high (>30%)"
    buckets[key].append(nd)
for k, v in buckets.items():
    if v:
        print(f"    max reach {k:<14} n={len(v):>2}  mean nDCG={statistics.mean(v):.3f}")

# ---------------------------------------------------------------------------
print()
print(BAR)
print("T2. ABLATION: remove only the broadly-reachable jewel")
print(BAR)
worst = max(reach, key=lambda k: reach[k])
full_nd, full_at = mean_ndcg(truth)
ablated = {k: v for k, v in truth.items() if k != worst}
abl_nd, abl_at = mean_ndcg(ablated)
print(f"  full labelled set ({len(truth)} jewels)      : nDCG={full_nd:.3f}  ATTFP={full_at:.1f}")
print(f"  minus {snapshot.node(worst).label:<22}: nDCG={abl_nd:.3f}  ATTFP={abl_at:.1f}")
print(f"  delta from removing one jewel            : {abl_nd - full_nd:+.3f} nDCG")

# ---------------------------------------------------------------------------
print()
print(BAR)
print("T3. FIX: exclusivity-adjusted criticality (keeps every label)")
print(BAR)
print(
    "  Down-weight each jewel by how reachable it is: adjusted = criticality x (1 - reach).\n"
    "  Rationale: an asset half the org can already touch carries little information\n"
    "  about which alert matters, regardless of how valuable it is in business terms.\n"
    "  Note this changes what blast radius MEANS: it is no longer proximity to value,\n"
    "  it is proximity to value that is not already broadly exposed."
)
adjusted = {j: truth[j] * (1.0 - reach[j]) for j in truth}
adj_nd, adj_at = mean_ndcg(adjusted)
print(f"\n  labelled, unadjusted : nDCG={full_nd:.3f}  ATTFP={full_at:.1f}")
print(f"  labelled, adjusted   : nDCG={adj_nd:.3f}  ATTFP={adj_at:.1f}")
print(f"  improvement          : {adj_nd - full_nd:+.3f} nDCG, {adj_at - full_at:+.1f} ATTFP")
print("\n  adjusted weights:")
for j, v in sorted(adjusted.items(), key=lambda kv: -kv[1]):
    print(f"    {truth[j]:.2f} -> {v:.3f}   {snapshot.node(j).label}")

print()
print(BAR)
print("CONCLUSION")
print(BAR)
verdict = (
    "SUPPORTED" if (r_pearson < -0.3 and adj_nd > full_nd) else "NOT SUPPORTED"
)
print(f"  Hypothesis {verdict}.")
if verdict == "SUPPORTED":
    print(
        "  The earlier 'dropping labels helps' anomaly was never about label quantity.\n"
        "  Broadly-reachable crown jewels flatten the blast-radius distribution and\n"
        "  destroy its discriminative power. Dropping labels helped only because it\n"
        "  happened to drop the broad ones. The principled fix is to weight jewels by\n"
        "  exclusivity rather than to discard them."
    )
