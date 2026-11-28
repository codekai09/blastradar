#!/usr/bin/env python3
"""Direct within-family test of the inverted-U, replacing the sign-flip test.

Why: run_signflip_extended.py showed the sign-flip instrument is degenerate.
When an org's jewels take two distinct reachability values, the "local r" is a
fixed two-group contrast (identical -0.298 across dozens of unrelated orgs),
not a slope. The original three-point evidence was two such artefacts plus one
genuine slope. So the inverted-U needs a direct test.

The controlled sweep (run_reachability_sweep.py) starts at 19.1% reach, so it
only ever saw the right limb. This starts from the lowest-reachability family
we have (siloed, ~4%) and raises reachability with the same leak mechanism.

PRE-REGISTERED PREDICTION (written before the first run):
  Inverted-U  : mean nDCG peaks at an INTERMEDIATE leak level, and both the
                no-leak and the highest-leak levels are at least 0.05 below
                that peak.
  Right-limb  : nDCG falls (or stays flat) from the start. Then siloed is
                already past the peak and the left limb is unobserved.
  Blast-score CV is reported alongside, because F1 predicts that CV, not
  reachability, tracks quality: CV should rise then fall if the U appears.
"""

from __future__ import annotations

import statistics

from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.mechanism import mean_quality, principals, reach_fractions
from blastradar.scoring.blast import build_index
from run_signflip_extended import leaky

BAR = "=" * 78
LEAKS = (0.0, 0.005, 0.01, 0.02, 0.05, 0.10, 0.20, 0.35, 0.60)
SEEDS = tuple(range(1337, 1347))


def cv(g, truth) -> float:
    idx = build_index(g, truth)
    xs = [idx.score_for(p) for p in principals(g)]
    m = statistics.mean(xs) if xs else 0.0
    return statistics.pstdev(xs) / m if m > 1e-9 else 0.0


def main() -> None:
    print(BAR)
    print("INVERTED-U, DIRECT TEST: siloed family, reachability raised by leak")
    print(BAR)
    print(f"  {'leak':>6}{'mean reach':>12}{'blast CV':>10}{'mean nDCG':>11}{'sd':>7}")
    rows = []
    for p in LEAKS:
        nd, reach, cvs = [], [], []
        for seed in SEEDS:
            g = leaky("siloed", p, seed)
            truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
            reach.append(statistics.mean(reach_fractions(g, set(truth)).values()))
            cvs.append(cv(g, truth))
            nd.append(mean_quality(g, truth, trials=12)[0])
        rows.append((p, statistics.mean(reach), statistics.mean(cvs), statistics.mean(nd)))
        print(f"  {p:>6.3f}{statistics.mean(reach) * 100:>11.1f}%{statistics.mean(cvs):>10.3f}"
              f"{statistics.mean(nd):>11.3f}{statistics.pstdev(nd):>7.3f}")

    peak = max(rows, key=lambda r: r[3])
    first, last = rows[0], rows[-1]
    interior = peak is not first and peak is not last
    u = interior and peak[3] - first[3] >= 0.05 and peak[3] - last[3] >= 0.05

    print("\n" + BAR)
    print("VERDICT (pre-registered)")
    print(BAR)
    print(f"  peak nDCG {peak[3]:.3f} at leak {peak[0]} ({peak[1] * 100:.1f}% reach); "
          f"no-leak {first[3]:.3f}; highest leak {last[3]:.3f}")
    if u:
        print("  INVERTED-U OBSERVED within one family. Left limb confirmed directly.")
    else:
        print("  NO INVERTED-U within this family. The left limb remains unobserved;")
        print("  the U rests on the cross-archetype comparison alone.")
    from blastradar.eval.mechanism import pearson
    print(f"  Pearson r across leak levels: CV vs nDCG {pearson([(r[2], r[3]) for r in rows]):+.3f}, "
          f"reach vs nDCG {pearson([(r[1], r[3]) for r in rows]):+.3f}")


if __name__ == "__main__":
    main()
