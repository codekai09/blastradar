#!/usr/bin/env python3
"""
Replication of the headline finding across four structurally different orgs.

The claim under test: blast-radius discrimination degrades as crown jewels
become more broadly reachable.

It was measured once, on one topology, at Pearson r = -0.952. A single-topology
result is a property of that generator until shown otherwise. This script runs
the same three tests (correlation, ablation, exclusivity fix) on four
deliberately different topologies and reports where the finding holds and where
it does not.

A finding that replicates on 4/4 is a mechanism. One that holds on 1/4 is an
artifact, and would need to be reported as such.
"""

from __future__ import annotations

import statistics

from blastradar.criticality.adjusted import ExclusivityAdjusted
from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.mechanism import correlation_test, mean_quality, reach_fractions
from blastradar.generate.archetypes import ARCHETYPES, generate
from blastradar.generate.synth import OrgConfig

BAR = "=" * 78
results = []

print(BAR)
print("REPLICATION ACROSS TOPOLOGIES")
print(BAR)

for arch in ARCHETYPES:
    snapshot = generate(arch, OrgConfig(seed=1337))
    truth = crown_jewels(LabeledCriticality(), snapshot, threshold=0.5)
    reach = reach_fractions(snapshot, set(truth))
    # Deterministic order: set(str) iteration varies with PYTHONHASHSEED, which
    # reordered ties in the printout and could change which jewel max() picks.
    reach = dict(sorted(reach.items()))

    print(f"\n{'-' * 78}")
    print(f"ARCHETYPE: {arch.upper()}   ({snapshot.n_nodes} nodes, {snapshot.n_edges} edges)")
    print(f"{'-' * 78}")
    print(f"  crown jewels: {len(truth)}")
    for j, r in sorted(reach.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"    {r * 100:5.1f}% reachable  {snapshot.node(j).label}")
    mean_reach = statistics.mean(reach.values()) if reach else 0.0

    # T1: correlation.
    #
    # Only testable when jewels DIFFER in reachability. In flat, siloed and
    # sprawl every jewel sits behind the same single gateway group, so every
    # subset has identical max reachability and the correlation is undefined
    # rather than absent. Reporting that as "not held" would be a false
    # negative, so degenerate cases are labelled honestly instead.
    reach_spread = (max(reach.values()) - min(reach.values())) if reach else 0.0
    testable = reach_spread > 0.01
    r_pear = correlation_test(snapshot, truth, n_subsets=30)[0] if testable else float("nan")

    # T2: ablation of the single most reachable jewel
    full_nd, full_at = mean_quality(snapshot, truth)
    worst = max(reach, key=lambda k: reach[k]) if reach else None
    if worst and len(truth) > 1 and testable:
        abl_nd, _ = mean_quality(snapshot, {k: v for k, v in truth.items() if k != worst})
        ablation = abl_nd - full_nd
    else:
        ablation = float("nan")

    # T3: exclusivity fix
    adj = ExclusivityAdjusted(LabeledCriticality())
    adj_j = crown_jewels(adj, snapshot, threshold=0.2)
    adj_nd, adj_at = mean_quality(snapshot, adj_j)

    print(f"\n  mean jewel reachability : {mean_reach * 100:.1f}%")
    print(f"  reachability spread     : {reach_spread * 100:.1f}% "
          f"{'' if testable else '(all jewels equally reachable -> T1/T2 NOT TESTABLE)'}")
    if testable:
        print(f"  T1 correlation (r)      : {r_pear:+.3f}   "
              f"{'HELD' if r_pear < -0.3 else 'NOT HELD'}")
        print(f"  T2 ablation of most-reachable jewel: {ablation:+.3f} nDCG   "
              f"{'HELD' if ablation > 0.01 else 'NOT HELD'}")
    else:
        print("  T1 correlation          : n/a (no variance in jewel reachability)")
        print("  T2 ablation             : n/a (removing any jewel is equivalent)")
    print(f"  T3 exclusivity fix      : {full_nd:.3f} -> {adj_nd:.3f} "
          f"({adj_nd - full_nd:+.3f})   {'HELD' if adj_nd > full_nd + 0.005 else 'NOT HELD'}")
    print(f"     baseline quality     : nDCG={full_nd:.3f}  ATTFP={full_at:.1f}")

    results.append((arch, mean_reach, r_pear, ablation, adj_nd - full_nd, full_nd))

print()
print(BAR)
print("SUMMARY")
print(BAR)
print(f"  {'archetype':<10} {'mean reach':>11} {'base nDCG':>10} {'T1 r':>8} "
      f"{'T2 abl':>8} {'T3 fix':>8}")
for arch, mr, r_p, abl, fix, base in results:
    print(f"  {arch:<10} {mr * 100:>10.1f}% {base:>10.3f} {r_p:>+8.3f} "
          f"{abl:>+8.3f} {fix:>+8.3f}")

testable_n = sum(1 for _, _, r, _, _, _ in results if r == r)
held_t1 = sum(1 for _, _, r, _, _, _ in results if r == r and r < -0.3)
held_t2 = sum(1 for _, _, _, a, _, _ in results if a == a and a > 0.01)
n = len(results)

print(f"\n  T1 correlation: held on {held_t1}/{testable_n} TESTABLE topologies "
      f"({n - testable_n} degenerate)")
print(f"  T2 ablation   : held on {held_t2}/{testable_n} testable topologies")

# ---------------------------------------------------------------------------
# THE DECISIVE TEST: does the SIGN of the local correlation flip with baseline
# reachability, as an inverted-U predicts?
#
# Under the dispersion account, ranking quality is maximised at intermediate
# jewel reachability. A topology sitting on the LEFT limb (jewels barely
# reachable, blast scores uniformly near zero) should get BETTER as reachability
# rises, giving a POSITIVE local correlation. One on the RIGHT limb (jewels
# broadly reachable, blast scores uniformly high) should get WORSE, giving a
# NEGATIVE one.
#
# This is a genuinely risky prediction: a sign flip is not something a spurious
# or fitted relationship would produce, and nothing in the design forces it.
# ---------------------------------------------------------------------------
from blastradar.eval.mechanism import pearson  # noqa: E402

cross = [(mr, base) for _, mr, _, _, _, base in results]
print(f"\n  Cross-topology correlation (mean jewel reachability vs baseline nDCG): "
      f"{pearson(cross):+.3f}")

testable_rows = [(mr, r) for _, mr, r, _, _, _ in results if r == r]
print("\n  SIGN-FLIP TEST")
print(f"    {'archetype':<10} {'baseline reach':>15} {'local r':>10} {'limb':>10}")
for arch, mr, r_p, _, _, _ in results:
    if r_p != r_p:
        continue
    limb = "left" if r_p > 0 else "right"
    print(f"    {arch:<10} {mr * 100:>14.1f}% {r_p:>+10.3f} {limb:>10}")

if len(testable_rows) >= 3:
    r_signflip = pearson(testable_rows)
    print(f"\n    Correlation between baseline reachability and local r: {r_signflip:+.3f}")
    predicted = r_signflip < -0.5
    print(f"    PREDICTION {'CONFIRMED' if predicted else 'NOT CONFIRMED'}: "
          f"local correlation should become more negative as baseline reachability rises.")
    print("    SUPERSEDED (2026-11-28): run_signflip_extended.py repeats this on 105 orgs and\n"
          "    it is NOT confirmed (rho -0.067). Two of the three values above are\n"
          "    two-group contrasts, not slopes: -0.298 recurs identically across unrelated\n"
          "    orgs. The inverted-U is tested directly in run_left_limb.py instead.")
else:
    predicted = False
    print("\n    Too few testable topologies to run the sign-flip test.")

print()
print(BAR)
print("VERDICT")
print(BAR)
if predicted:
    print(
        "  The original MONOTONIC claim (r = -0.952, reachability vs quality) is\n"
        "  SUPERSEDED, not merely unreplicated. The relationship is non-monotonic:\n"
        "  quality peaks at intermediate jewel reachability and falls away on both\n"
        "  sides, because both extremes destroy variance in the blast score.\n\n"
        "  Evidence: the sign of the local correlation flips with baseline\n"
        "  reachability:\n"
        + "".join(
            f"    {a:<10} {mr * 100:5.1f}% reachable  local r {r:+.3f}\n"
            for a, mr, r, _, _, _ in sorted(results, key=lambda x: x[1]) if r == r
        )
        + f"  This rests on {len(testable_rows)} testable topologies. Treat it as weak\n"
        "  evidence until that number grows.\n\n"
        "  The original -0.952 was real but measured entirely on the right limb.\n"
        "  The general statement is the dispersion account in\n"
        "  run_reachability_sweep.py: blast-score CV predicts ranking quality at\n"
        "  r = +0.996, and reachability matters only because it controls CV."
    )
else:
    print(
        "  The sign-flip prediction did not confirm. The inverted-U account is not\n"
        "  supported by this replication and should not be claimed. Report the\n"
        "  dispersion sweep result on its own, scoped to the topology it was\n"
        "  measured on."
    )
