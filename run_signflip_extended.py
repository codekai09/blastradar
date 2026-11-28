#!/usr/bin/env python3
"""O2: does the sign-flip prediction survive more than three points?

The inverted-U account (HANDOFF F1, X2) makes a risky prediction: an org on the
LEFT limb (jewels barely reachable) should get BETTER as jewel reachability
rises, an org on the RIGHT limb should get WORSE. So the local correlation
between jewel-subset reachability and ranking quality should fall as baseline
reachability rises. `run_replication.py` tested this on three orgs (r = -0.632).

DESIGN. One mechanism applied to every testable archetype: a "leak" group with
an edge into Domain Admins, joined by a fraction p of users. This raises
baseline reachability without changing the jewels, their criticality or the
alert generator. Archetypes x leak levels x generator seeds gives many orgs.

CAVEAT RECORDED BEFORE RUNNING. `correlation_test` correlates each jewel
subset's MAX reachability with quality. If an org's jewels take only two
distinct reachability values, its local r is a two-group contrast and comes out
near +/-1 regardless of slope (siloed's +1.000 in the mid-sem deck is exactly
this). Each point therefore reports how many distinct max-reach values it rests
on, and the test is repeated on points with >= 3.

PRE-REGISTERED DECISION RULE:
  CONFIRMED iff, across testable orgs, Spearman rho(baseline reach, local r)
  <= -0.5, a one-sided permutation test gives p < 0.01, AND rho < 0 within at
  least 2 of the 3 archetypes. Otherwise NOT CONFIRMED.
"""

from __future__ import annotations

import random
import statistics

from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.mechanism import correlation_test, reach_fractions
from blastradar.generate.archetypes import generate
from blastradar.generate.synth import OrgConfig
from blastradar.graph.edges import EdgeAttributes, EdgeType
from blastradar.graph.model import Node, NodeType

BAR = "=" * 78
ARCHS = ("tiered", "siloed", "sprawl")
LEAKS = (0.0, 0.01, 0.02, 0.05, 0.10, 0.20, 0.35)
SEEDS = tuple(range(1337, 1342))
N_PERM = 5000


def leaky(arch: str, p: float, seed: int):
    g = generate(arch, OrgConfig(seed=seed))
    if p > 0:
        rng = random.Random(seed * 31 + int(p * 1000))
        g.add_node(Node("grp-leak", NodeType.GROUP, "Legacy Access Group"))
        g.add_edge("grp-leak", "grp-domain-admins", EdgeAttributes(EdgeType.MEMBER_OF))
        for n in list(g.nodes()):
            if n.node_type == NodeType.USER and rng.random() < p:
                g.add_edge(n.node_id, "grp-leak", EdgeAttributes(EdgeType.MEMBER_OF))
    return g


def ranks(xs):
    order = sorted(range(len(xs)), key=lambda i: xs[i])
    r = [0.0] * len(xs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        for k in range(i, j + 1):
            r[order[k]] = (i + j) / 2
        i = j + 1
    return r


def spearman(pairs):
    if len(pairs) < 3:
        return float("nan")
    a, b = ranks([p[0] for p in pairs]), ranks([p[1] for p in pairs])
    ma, mb = statistics.mean(a), statistics.mean(b)
    num = sum((x - ma) * (y - mb) for x, y in zip(a, b))
    den = (sum((x - ma) ** 2 for x in a) * sum((y - mb) ** 2 for y in b)) ** 0.5
    return num / den if den else float("nan")


def perm_p(pairs, observed):
    rng = random.Random(0)
    xs, ys = [p[0] for p in pairs], [p[1] for p in pairs]
    hits = 0
    for _ in range(N_PERM):
        rng.shuffle(ys)
        if spearman(list(zip(xs, ys))) <= observed:
            hits += 1
    return (hits + 1) / (N_PERM + 1)


def report(label, pts):
    pairs = [(m, r) for _, _, _, m, r, _ in pts]
    rho = spearman(pairs)
    p = perm_p(pairs, rho) if pairs else float("nan")
    within = {a: spearman([(m, r) for a_, _, _, m, r, _ in pts if a_ == a]) for a in ARCHS}
    print(f"\n  {label}: n={len(pairs)}  Spearman rho={rho:+.3f}  one-sided perm p={p:.4f}")
    print("  within archetype: " + "  ".join(f"{a} {v:+.3f}" for a, v in within.items()))
    return rho, p, within


def main() -> None:
    print(BAR)
    print("O2: EXTENDED SIGN-FLIP TEST")
    print(BAR)
    print(f"  {'arch':<8}{'leak':>6}{'seed':>6}{'mean reach':>12}{'local r':>10}{'distinct':>10}")
    pts = []
    for arch in ARCHS:
        for p in LEAKS:
            for seed in SEEDS:
                g = leaky(arch, p, seed)
                truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
                reach = dict(sorted(reach_fractions(g, set(truth)).items()))
                spread = max(reach.values()) - min(reach.values())
                if spread <= 0.01:
                    continue
                r, pairs = correlation_test(g, truth, n_subsets=30)
                distinct = len({round(x, 6) for x, _ in pairs})
                mean_reach = statistics.mean(reach.values())
                pts.append((arch, p, seed, mean_reach, r, distinct))
                print(f"  {arch:<8}{p:>6.2f}{seed:>6}{mean_reach * 100:>11.1f}%{r:>+10.3f}{distinct:>10}")

    print("\n" + BAR)
    print("RESULTS")
    print(BAR)
    rho, p, within = report("all testable orgs", pts)
    rho3, p3, _ = report("orgs whose local r rests on >= 3 distinct values",
                         [x for x in pts if x[5] >= 3])

    # Where does the sign flip? Local r averaged in reachability bands.
    print("\n  local r by baseline-reachability band:")
    bands = [(0, 0.05), (0.05, 0.10), (0.10, 0.20), (0.20, 0.35), (0.35, 1.01)]
    for lo, hi in bands:
        rs = [r for _, _, _, m, r, _ in pts if lo <= m < hi]
        if rs:
            print(f"    {lo * 100:>4.0f}-{min(hi, 1) * 100:<4.0f}%  n={len(rs):>3}  "
                  f"mean local r {statistics.mean(rs):+.3f}  "
                  f"positive {sum(r > 0 for r in rs)}/{len(rs)}")

    print("\n" + BAR)
    print("VERDICT (pre-registered)")
    print(BAR)
    n_within = sum(v < 0 for v in within.values() if v == v)
    ok = rho <= -0.5 and p < 0.01 and n_within >= 2
    print(f"  rho {rho:+.3f} (need <= -0.5), p {p:.4f} (need < 0.01), "
          f"negative within {n_within}/3 archetypes (need >= 2)")
    print(f"  SIGN-FLIP PREDICTION: {'CONFIRMED' if ok else 'NOT CONFIRMED'}")
    print(f"  Robustness (>= 3 distinct values only): rho {rho3:+.3f}, p {p3:.4f}")
    print("  Points sharing an archetype are not independent; the within-archetype\n"
          "  requirement exists so that one archetype cannot carry the result alone.")


if __name__ == "__main__":
    main()
