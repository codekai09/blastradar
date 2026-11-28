#!/usr/bin/env python3
"""O1: does Exclusivity earn its place END-TO-END, not just on set recovery?

Background. `run_track2.py` Q3 ablates each Track 2 signal and measures the
change in RECOVERY F1 against the labelled jewel set. Exclusivity came out
harmful there (+0.268 mean F1 when removed). It was kept on the argument that
recovery is not the objective: a signal can hurt set recovery while improving
the ordering that reaches an analyst. That argument was untested. This tests it.

PRE-REGISTERED EXPECTATION (written before the first run):
  Removing exclusivity should HURT end-to-end nDCG, at least on tiered and
  sprawl. Mechanism: exclusivity discounts broadly-reachable nodes, which keeps
  them out of the inferred jewel set, which keeps blast-score dispersion high
  (F1 in HANDOFF). If removal improves or ties ranking, the retention argument
  fails and the signal should be dropped or down-weighted.

PRE-REGISTERED DECISION RULE (primary threshold 0.6, the Track 2 best-F1 one):
  JUSTIFIED  : mean delta when removed <= -0.02 AND negative on >= 3/4 topologies
  HARMFUL    : mean delta when removed >= +0.02
  INERT      : anything else
  Thresholds 0.5 and 0.7 are reported as a robustness check, not used to decide.

A CIRCULARITY TRAP THIS SCRIPT AVOIDS. `eval.mechanism.mean_quality` picks its
attacker as the principal closest to whatever jewels it is given. Passing it
the INFERRED jewels would let the scorer under test choose the ground truth,
so every condition would be graded against its own answer key. Here the
attacker is always chosen from the LABELLED jewels, and only the ranking index
is built from the inferred ones.

Evidence sources:
  A. Generic favourable scenario on all four archetypes x 10 generator seeds x
     12 noise draws. Paired across conditions (same orgs, same alerts).
  B. The five hand-built tiered scenarios S1-S5 at seed 1337, as in Q2.
"""

from __future__ import annotations

import statistics

import blastradar.criticality.inferred as inf_mod
from blastradar.criticality.base import crown_jewels
from blastradar.criticality.inferred import InferredCriticality
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.mechanism import generic_scenario
from blastradar.eval.metrics import evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS
from blastradar.generate.archetypes import ARCHETYPES, generate
from blastradar.generate.synth import OrgConfig, generate_org
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import rank_alerts, rank_severity_plus_ioc

BAR = "=" * 78
SEEDS = tuple(range(1337, 1347))
TRIALS = 12
PRIMARY_TH = 0.6
THRESHOLDS = (0.5, 0.6, 0.7)
SIGNALS = {
    "protection": "W_PROTECTION",
    "exclusivity": "W_EXCLUSIVITY",
    "terminality": "W_TERMINALITY",
    "guardedness": "W_GUARDEDNESS",
}
# Authority is already 0.0, so ablating it is a no-op and is not reported.


def inferred_jewels(snapshot, th: float, drop: str | None) -> dict[str, float]:
    attr = SIGNALS.get(drop) if drop else None
    saved = getattr(inf_mod, attr) if attr else None
    if attr:
        setattr(inf_mod, attr, 0.0)
    try:
        scores = InferredCriticality(seed=0).score(snapshot)
    finally:
        if attr:
            setattr(inf_mod, attr, saved)
    return {k: v for k, v in scores.items() if v >= th}


def quality(snapshot, truth, rank_jewels) -> tuple[float, float]:
    """Attacker chosen by TRUTH; ranking done with RANK_JEWELS."""
    index = build_index(snapshot, rank_jewels)
    nd, at = [], []
    for t in range(TRIALS):
        alerts, rel = generic_scenario(snapshot, truth, seed=t)
        if not alerts:
            continue
        r = evaluate_ranking([s.alert_id for s in rank_alerts(alerts, snapshot, index)], rel)
        nd.append(r.ndcg)
        if r.attfp is not None:
            at.append(r.attfp)
    return statistics.mean(nd), (statistics.mean(at) if at else float("nan"))


def part_a(th: float, verbose: bool) -> dict[str, dict[str, float]]:
    conds = [None, *SIGNALS]
    # results[cond][arch] -> list of per-seed nDCG
    nd = {c: {a: [] for a in ARCHETYPES} for c in conds}
    labelled = {a: [] for a in ARCHETYPES}
    sizes = {c: {a: [] for a in ARCHETYPES} for c in conds}
    for arch in ARCHETYPES:
        for seed in SEEDS:
            g = generate(arch, OrgConfig(seed=seed))
            truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
            if not truth:
                continue
            labelled[arch].append(quality(g, truth, truth)[0])
            for c in conds:
                j = inferred_jewels(g, th, c)
                sizes[c][arch].append(len(j))
                nd[c][arch].append(quality(g, truth, j)[0])

    deltas = {}
    if verbose:
        print(f"\n  threshold {th}   ({len(SEEDS)} generator seeds x {TRIALS} noise draws)")
        print(f"  {'condition':<22}" + "".join(f"{a:>10}" for a in ARCHETYPES) + f"{'mean':>9}")
        row = [statistics.mean(labelled[a]) for a in ARCHETYPES]
        print(f"  {'labelled jewels (ref)':<22}" + "".join(f"{v:>10.3f}" for v in row)
              + f"{statistics.mean(row):>9.3f}")
        row = [statistics.mean(nd[None][a]) for a in ARCHETYPES]
        print(f"  {'inferred, all signals':<22}" + "".join(f"{v:>10.3f}" for v in row)
              + f"{statistics.mean(row):>9.3f}")
        print(f"  {'  mean jewel-set size':<22}"
              + "".join(f"{statistics.mean(sizes[None][a]):>10.1f}" for a in ARCHETYPES))
        print(f"\n  nDCG delta when signal removed (negative = signal was helping)")
    for c in SIGNALS:
        per_arch = []
        for a in ARCHETYPES:
            paired = [x - y for x, y in zip(nd[c][a], nd[None][a])]
            per_arch.append(statistics.mean(paired))
        deltas[c] = {"per_arch": per_arch, "mean": statistics.mean(per_arch)}
        if verbose:
            sz = "".join(f"{statistics.mean(sizes[c][a]):>6.1f}" for a in ARCHETYPES)
            print(f"  {'- ' + c:<22}" + "".join(f"{v:>+10.3f}" for v in per_arch)
                  + f"{deltas[c]['mean']:>+9.3f}   set sizes:{sz}")
    if verbose:
        # Seed-level consistency for exclusivity: how many of the 40 orgs agree?
        ex = [x - y for a in ARCHETYPES for x, y in zip(nd["exclusivity"][a], nd[None][a])]
        neg = sum(d < -1e-9 for d in ex)
        pos = sum(d > 1e-9 for d in ex)
        print(f"\n  exclusivity, per-org: removal hurt {neg}, helped {pos}, "
              f"no change {len(ex) - neg - pos}  (of {len(ex)} orgs)")
    return deltas


def part_b() -> None:
    snapshot = generate_org(OrgConfig())
    truth = crown_jewels(LabeledCriticality(), snapshot, threshold=0.5)
    idx = {c: build_index(snapshot, inferred_jewels(snapshot, PRIMARY_TH, c))
           for c in [None, *SIGNALS]}
    idx_lab = build_index(snapshot, truth)
    hdr = ["labelled", "inferred", *[f"-{c[:5]}" for c in SIGNALS], "sev+IOC"]
    print(f"\n  {'scenario':<22}" + "".join(f"{h:>10}" for h in hdr))
    sums = [0.0] * len(hdr)
    for build in ALL_SCENARIOS:
        sc = build(snapshot)
        vals = [evaluate_ranking([s.alert_id for s in rank_alerts(sc.alerts, snapshot, idx_lab)],
                                 sc.relevance).ndcg]
        for c in [None, *SIGNALS]:
            vals.append(evaluate_ranking(
                [s.alert_id for s in rank_alerts(sc.alerts, snapshot, idx[c])], sc.relevance).ndcg)
        vals.append(evaluate_ranking([s.alert_id for s in rank_severity_plus_ioc(sc.alerts)],
                                     sc.relevance).ndcg)
        sums = [s + v for s, v in zip(sums, vals)]
        print(f"  {sc.name:<22}" + "".join(f"{v:>10.3f}" for v in vals))
    n = len(ALL_SCENARIOS)
    print(f"  {'MEAN':<22}" + "".join(f"{s / n:>10.3f}" for s in sums))


def main() -> None:
    print(BAR)
    print("O1: END-TO-END SIGNAL ABLATION (Track 2)")
    print(BAR)
    print("PART A: generic scenario, attacker fixed by LABELLED jewels, ranked by INFERRED")
    results = {th: part_a(th, verbose=True) for th in THRESHOLDS}

    print("\n" + BAR)
    print("PART B: hand-built tiered scenarios S1-S5 (seed 1337, threshold 0.6)")
    print(BAR)
    part_b()

    print("\n" + BAR)
    print("VERDICT (pre-registered rule, primary threshold 0.6)")
    print(BAR)
    ex = results[PRIMARY_TH]["exclusivity"]
    n_neg = sum(d < 0 for d in ex["per_arch"])
    if ex["mean"] <= -0.02 and n_neg >= 3:
        verdict = "JUSTIFIED: exclusivity helps end-to-end ranking."
    elif ex["mean"] >= 0.02:
        verdict = "HARMFUL: exclusivity hurts end-to-end ranking too."
    else:
        verdict = "INERT end-to-end: neither the retention argument nor removal is supported."
    print(f"  exclusivity removed: mean {ex['mean']:+.3f}, negative on {n_neg}/4 topologies")
    print(f"  {verdict}")
    print("  robustness: " + ", ".join(
        f"th {th}: {results[th]['exclusivity']['mean']:+.3f}" for th in THRESHOLDS))


if __name__ == "__main__":
    main()
