#!/usr/bin/env python3
"""O4: which rule turns inferred criticality into a crown-jewel set?

Problem (HANDOFF O4): with the Track 2 rule (rescaled score >= 0.6) inference
flags 140-210 nodes as jewels on flat and siloed, and end-to-end nDCG collapses
(siloed 0.548 labelled -> 0.075 inferred). Diagnosis in criticality/select.py.

PROTOCOL (fixed before the first run):
  * CALIBRATION seeds 2000-2019 choose the rule and its parameters, by mean
    nDCG@10 over the four archetypes (equal weight).
  * EVALUATION seeds 1337-1346 (the O1 seeds) and the hand-built tiered
    scenarios S1-S5 at seed 1337 are never seen during calibration.
  * Attacker is always chosen from LABELLED jewels (same anti-circularity rule
    as run_exclusivity_e2e.py); only the ranking index uses inferred jewels.

PRE-REGISTERED ADOPTION RULE:
  Replace relative(0.6) with the calibrated rule only if, on the EVALUATION
  seeds, it improves mean nDCG by >= 0.02 AND it does not lower S1-S5 mean
  nDCG by more than 0.02. Otherwise keep relative(0.6) and report the failure.
"""

from __future__ import annotations

import statistics

from blastradar.criticality import select
from blastradar.criticality.base import crown_jewels
from blastradar.criticality.inferred import InferredCriticality
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.mechanism import generic_scenario
from blastradar.eval.metrics import evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS
from blastradar.generate.archetypes import ARCHETYPES, generate
from blastradar.generate.synth import OrgConfig, generate_org
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import rank_alerts

BAR = "=" * 78
CALIB = tuple(range(2000, 2020))
EVAL = tuple(range(1337, 1347))
TRIALS = 12

RULES: dict[str, tuple] = {}
for th in (0.5, 0.6, 0.7):
    RULES[f"relative({th})"] = (select.relative, th)
for a in (0.45, 0.5, 0.55, 0.6, 0.65, 0.7):
    RULES[f"absolute({a})"] = (select.absolute, a)
    for k in (4, 6, 8, 12):
        RULES[f"capped({a},{k})"] = (select.capped, a, k)
CURRENT = "relative(0.6)"


def quality(g, truth, jewels) -> float:
    index = build_index(g, jewels)
    out = []
    for t in range(TRIALS):
        alerts, rel = generic_scenario(g, truth, seed=t)
        out.append(evaluate_ranking([s.alert_id for s in rank_alerts(alerts, g, index)], rel).ndcg)
    return statistics.mean(out)


def sweep(seeds, rules):
    """per[rule][arch] -> list of nDCG; size[rule][arch] -> list of set sizes."""
    per = {r: {a: [] for a in ARCHETYPES} for r in rules}
    size = {r: {a: [] for a in ARCHETYPES} for r in rules}
    lab = {a: [] for a in ARCHETYPES}
    for arch in ARCHETYPES:
        for seed in seeds:
            g = generate(arch, OrgConfig(seed=seed))
            truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
            if not truth:
                continue
            lab[arch].append(quality(g, truth, truth))
            sc = InferredCriticality(seed=0)
            scores = sc.score(g)
            for r in rules:
                fn, *args = RULES[r]
                j = fn(sc, scores, *args)
                size[r][arch].append(len(j))
                per[r][arch].append(quality(g, truth, j))
    return per, size, lab


def mean_over_arch(d):
    return statistics.mean(statistics.mean(d[a]) for a in ARCHETYPES)


def row(name, d, sz=None):
    vals = [statistics.mean(d[a]) for a in ARCHETYPES]
    s = f"  {name:<20}" + "".join(f"{v:>9.3f}" for v in vals) + f"{statistics.mean(vals):>9.3f}"
    if sz:
        s += "   sizes " + " ".join(f"{statistics.mean(sz[a]):5.1f}" for a in ARCHETYPES)
    return s


def s1_s5(rule) -> float:
    g = generate_org(OrgConfig())
    sc = InferredCriticality(seed=0)
    scores = sc.score(g)
    fn, *args = RULES[rule]
    idx = build_index(g, fn(sc, scores, *args))
    vals = []
    for build in ALL_SCENARIOS:
        sc_ = build(g)
        vals.append(evaluate_ranking([s.alert_id for s in rank_alerts(sc_.alerts, g, idx)],
                                     sc_.relevance).ndcg)
    return statistics.mean(vals), vals


def main() -> None:
    hdr = f"  {'rule':<20}" + "".join(f"{a:>9}" for a in ARCHETYPES) + f"{'mean':>9}"
    print(BAR)
    print(f"O4 CALIBRATION  (seeds {CALIB[0]}-{CALIB[-1]}, {len(RULES)} rules)")
    print(BAR)
    per, size, lab = sweep(CALIB, list(RULES))
    ranked = sorted(RULES, key=lambda r: -mean_over_arch(per[r]))
    print(hdr)
    print(row("labelled (ref)", lab))
    print(row(CURRENT + " *now*", per[CURRENT], size[CURRENT]))
    for r in ranked[:8]:
        print(row(r, per[r], size[r]))
    best = ranked[0]
    print(f"\n  Calibrated choice: {best}")

    print("\n" + BAR)
    print(f"O4 EVALUATION  (held-out seeds {EVAL[0]}-{EVAL[-1]} and S1-S5)")
    print(BAR)
    per_e, size_e, lab_e = sweep(EVAL, [CURRENT, best])
    print(hdr)
    print(row("labelled (ref)", lab_e))
    print(row(CURRENT, per_e[CURRENT], size_e[CURRENT]))
    print(row(best, per_e[best], size_e[best]))
    gain = mean_over_arch(per_e[best]) - mean_over_arch(per_e[CURRENT])

    cur_s, cur_v = s1_s5(CURRENT)
    new_s, new_v = s1_s5(best)
    print(f"\n  S1-S5 nDCG  {CURRENT}: " + " ".join(f"{v:.3f}" for v in cur_v) + f"  mean {cur_s:.3f}")
    print(f"  S1-S5 nDCG  {best}: " + " ".join(f"{v:.3f}" for v in new_v) + f"  mean {new_s:.3f}")

    print("\n" + BAR)
    print("VERDICT (pre-registered rule)")
    print(BAR)
    print(f"  held-out gain: {gain:+.3f}   S1-S5 change: {new_s - cur_s:+.3f}")
    if gain >= 0.02 and new_s - cur_s >= -0.02:
        print(f"  ADOPT {best}.")
    else:
        print(f"  KEEP {CURRENT}. The calibrated rule did not clear the bar.")


if __name__ == "__main__":
    main()
