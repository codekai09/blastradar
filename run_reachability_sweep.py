#!/usr/bin/env python3
"""
Controlled sweep of crown-jewel reachability.

WHY THIS EXPERIMENT EXISTS

The original finding claimed a monotonic negative relationship between crown-jewel
reachability and ranking quality, measured at Pearson r = -0.952. Replication
across four topologies (`run_replication.py`) did not reproduce it, and the
cross-topology numbers suggested why:

    siloed    4.1% mean jewel reachability -> nDCG 0.529
    tiered    6.4%                          -> nDCG 0.969
    sprawl   24.7%                          -> nDCG 0.474
    flat    100.0%                          -> nDCG 0.026

(Corrected 2026-11-28 against run_replication.py output. An earlier copy of
this table showed siloed at 0.0% / 0.026, which was flat's quality; it reached
the mid-semester deck, slide 10.)

That is not monotonic. Both EXTREMES rank badly, and for different reasons:

  - At high reachability, everyone is close to a crown jewel, so blast score is
    uniformly high and separates nothing. This is the original mechanism.
  - At near-zero reachability, nobody can reach a crown jewel, so blast score is
    uniformly ZERO and separates nothing. The term is not misleading here, it is
    simply absent, and the ranking degenerates to severity plus threat intel.

Both are the same underlying failure (no variance in the signal) reached from
opposite directions. The original r = -0.952 was real but measured over a
restricted range (1.3% to 19.1% reachability), which sits entirely on the
descending limb of what appears to be an inverted-U.

This script tests that directly by taking one fixed topology and varying ONLY
the fraction of principals with a path to the crown jewels. Everything else is
held constant, so any change in ranking quality is attributable to reachability
alone.
"""

from __future__ import annotations

import random
import statistics

from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.mechanism import mean_quality, reach_fractions
from blastradar.generate.synth import OrgConfig, generate_org
from blastradar.graph.edges import EdgeAttributes, EdgeType
from blastradar.graph.model import Node, NodeType
from blastradar.scoring.blast import build_index

BAR = "=" * 78


def build_with_reachability(p: float, seed: int = 1337):
    """Tiered org with a controlled fraction p of users granted a jewel path.

    Implemented by adding one synthetic group with an edge into the admin plane
    and enrolling a random p-fraction of users. This changes reachability
    without changing the number of jewels, their criticality, the alert set, or
    any other structural property.
    """
    cfg = OrgConfig(seed=seed)
    g = generate_org(cfg)
    rng = random.Random(seed + 7)

    g.add_node(Node("grp-broad-access", NodeType.GROUP, "Broad Access Group"))
    g.add_edge("grp-broad-access", "grp-domain-admins", EdgeAttributes(EdgeType.MEMBER_OF))

    users = [n.node_id for n in g.nodes() if n.node_type == NodeType.USER]
    for u in users:
        if rng.random() < p:
            g.add_edge(u, "grp-broad-access", EdgeAttributes(EdgeType.MEMBER_OF))
    return g


print(BAR)
print("CONTROLLED REACHABILITY SWEEP (one topology, reachability varied alone)")
print(BAR)
print(f"  {'grant p':>8} {'actual reach':>13} {'blast CV':>9} {'mean nDCG@10':>13} {'ATTFP':>7}")

rows = []
for p in (0.0, 0.02, 0.05, 0.10, 0.20, 0.35, 0.50, 0.75, 1.0):
    g = build_with_reachability(p)
    truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
    reach = reach_fractions(g, set(truth))
    actual = max(reach.values()) if reach else 0.0

    index = build_index(g, truth)
    principal_scores = [
        index.score_for(n.node_id)
        for n in g.nodes()
        if n.node_type in (NodeType.USER, NodeType.SERVICE_ACCOUNT)
    ]
    mean_s = statistics.mean(principal_scores) if principal_scores else 0.0
    sd_s = statistics.pstdev(principal_scores) if len(principal_scores) > 1 else 0.0
    cv = (sd_s / mean_s) if mean_s > 1e-9 else 0.0

    nd, at = mean_quality(g, truth, trials=10)
    rows.append((p, actual, cv, nd, at))
    print(f"  {p:>8.0%} {actual * 100:>12.1f}% {cv:>9.3f} {nd:>13.3f} {at:>7.1f}")

print()
print(BAR)
print("INTERPRETATION")
print(BAR)

best = max(rows, key=lambda r: r[3])
worst_low = rows[0]
worst_high = rows[-1]

print(f"  peak quality at grant p={best[0]:.0%} (actual reach {best[1] * 100:.1f}%): "
      f"nDCG={best[3]:.3f}")
print(f"  at p=0%   (reach {worst_low[1] * 100:.1f}%): nDCG={worst_low[3]:.3f}")
print(f"  at p=100% (reach {worst_high[1] * 100:.1f}%): nDCG={worst_high[3]:.3f}")

is_inverted_u = best[3] > worst_low[3] + 0.02 and best[3] > worst_high[3] + 0.02
print(f"\n  Inverted-U shape: {'CONFIRMED' if is_inverted_u else 'NOT CONFIRMED'}")
if not is_inverted_u and worst_low[1] > 0.05:
    print(
        f"    Expected on this sweep: its lowest reachability is {worst_low[1] * 100:.1f}%,\n"
        "    so it spans only the right limb. Left-limb evidence comes from the\n"
        "    cross-topology replication (run_replication.py), not from here."
    )

# Does the blast-score CV explain ranking quality better than reachability does?
from blastradar.eval.mechanism import pearson  # noqa: E402

r_reach = pearson([(r[1], r[3]) for r in rows])
r_cv = pearson([(r[2], r[3]) for r in rows])
print(f"\n  Pearson r, reachability vs nDCG : {r_reach:+.3f}")
print(f"  Pearson r, blast-score CV vs nDCG: {r_cv:+.3f}")
print(
    "\n  If CV correlates more strongly than reachability, then reachability was\n"
    "  only ever a PROXY for the real driver, which is variance in the blast score.\n"
    "  That is the more general statement of the mechanism, and it is the one that\n"
    "  explains both failure modes with a single cause."
)

print()
if abs(r_cv) > abs(r_reach):
    print("  REVISED FINDING: the driver is blast-score DISPERSION, not reachability.")
    print("  Reachability matters only because it controls dispersion, and it does so")
    print("  non-monotonically: too little and every score is zero, too much and every")
    print("  score is high. Either way the term separates nothing.")
    print("\n  This supersedes the earlier monotonic claim, which was measured over a")
    print("  restricted reachability range that happened to lie on one limb of the curve.")
else:
    print("  Reachability remains the better predictor; the dispersion account is not")
    print("  supported by this sweep and should not be claimed.")
