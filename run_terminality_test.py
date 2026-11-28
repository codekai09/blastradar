#!/usr/bin/env python3
"""O5: should Terminality be dropped from Track 2 inference?

Found, not pre-registered, in run_exclusivity_e2e.py: removing terminality
IMPROVED end-to-end nDCG by +0.057 mean at relative thresholds 0.5 and 0.6,
despite helping recovery F1. A finding you went looking for after seeing the
data needs a fresh test before anyone acts on it. This is that test.

PROTOCOL (fixed before the first run):
  * FRESH seeds 3000-3019, used by no earlier experiment.
  * Removal RENORMALISES the remaining weights back to a sum of 1.0. The
    default jewel rule is now an ABSOLUTE raw-score cutoff (select.py); merely
    zeroing a weight would lower every raw score and shrink the jewel set for
    reasons unrelated to terminality.
  * Attacker chosen from LABELLED jewels; ranking uses inferred jewels.
  * Reported under both the default rule and relative(0.6), the rule the
    original observation was made under.

PRE-REGISTERED DECISION RULE (default selection rule only):
  DROP terminality iff removing it improves mean nDCG by >= 0.02 over the
  four archetypes, improves it on >= 2 of the 3 non-degenerate archetypes
  (flat is degenerate: labelled jewels score 0.026 there), and does not lower
  S1-S5 mean nDCG by more than 0.02. Otherwise KEEP.
"""

from __future__ import annotations

import statistics
from contextlib import contextmanager

import blastradar.criticality.inferred as inf_mod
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
SEEDS = tuple(range(3000, 3020))
TRIALS = 12
ATTRS = ("W_PROTECTION", "W_EXCLUSIVITY", "W_TERMINALITY", "W_AUTHORITY", "W_GUARDEDNESS")
NON_DEGENERATE = ("tiered", "siloed", "sprawl")


@contextmanager
def without(attr: str | None):
    saved = {a: getattr(inf_mod, a) for a in ATTRS}
    try:
        if attr:
            setattr(inf_mod, attr, 0.0)
            total = sum(getattr(inf_mod, a) for a in ATTRS)
            for a in ATTRS:
                setattr(inf_mod, a, getattr(inf_mod, a) / total)
        yield
    finally:
        for a, v in saved.items():
            setattr(inf_mod, a, v)


def jewels(g, rule: str, drop: str | None):
    with without(drop):
        sc = InferredCriticality(seed=0)
        scores = sc.score(g)
    if rule == "default":
        return select.default_jewels(sc, scores)
    return select.relative(sc, scores, 0.6)


def quality(g, truth, j) -> float:
    idx = build_index(g, j)
    out = []
    for t in range(TRIALS):
        alerts, rel = generic_scenario(g, truth, seed=t)
        out.append(evaluate_ranking([s.alert_id for s in rank_alerts(alerts, g, idx)], rel).ndcg)
    return statistics.mean(out)


def s1_s5(rule, drop) -> float:
    g = generate_org(OrgConfig())
    idx = build_index(g, jewels(g, rule, drop))
    return statistics.mean(
        evaluate_ranking([s.alert_id for s in rank_alerts(sc.alerts, g, idx)], sc.relevance).ndcg
        for sc in (b(g) for b in ALL_SCENARIOS)
    )


def main() -> None:
    print(BAR)
    print(f"O5: TERMINALITY, fresh seeds {SEEDS[0]}-{SEEDS[-1]}, renormalised removal")
    print(BAR)
    verdict_inputs = None
    for rule in ("default", "relative(0.6)"):
        base = {a: [] for a in ARCHETYPES}
        drop = {a: [] for a in ARCHETYPES}
        for arch in ARCHETYPES:
            for seed in SEEDS:
                g = generate(arch, OrgConfig(seed=seed))
                truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
                if not truth:
                    continue
                base[arch].append(quality(g, truth, jewels(g, rule, None)))
                drop[arch].append(quality(g, truth, jewels(g, rule, "W_TERMINALITY")))
        d = {a: statistics.mean(x - y for x, y in zip(drop[a], base[a])) for a in ARCHETYPES}
        mean_d = statistics.mean(d.values())
        s_base, s_drop = s1_s5(rule, None), s1_s5(rule, "W_TERMINALITY")
        print(f"\n  rule: {rule}")
        print(f"  {'':<22}" + "".join(f"{a:>9}" for a in ARCHETYPES) + f"{'mean':>9}")
        print(f"  {'with terminality':<22}" + "".join(f"{statistics.mean(base[a]):>9.3f}" for a in ARCHETYPES))
        print(f"  {'without (renorm.)':<22}" + "".join(f"{statistics.mean(drop[a]):>9.3f}" for a in ARCHETYPES))
        print(f"  {'delta':<22}" + "".join(f"{d[a]:>+9.3f}" for a in ARCHETYPES) + f"{mean_d:>+9.3f}")
        print(f"  S1-S5 mean: {s_base:.3f} -> {s_drop:.3f} ({s_drop - s_base:+.3f})")
        if rule == "default":
            verdict_inputs = (mean_d, sum(d[a] > 0 for a in NON_DEGENERATE), s_drop - s_base)

    mean_d, n_pos, s_delta = verdict_inputs
    print("\n" + BAR)
    print("VERDICT (pre-registered, default rule)")
    print(BAR)
    print(f"  mean delta {mean_d:+.3f}; improves on {n_pos}/3 non-degenerate; S1-S5 {s_delta:+.3f}")
    if mean_d >= 0.02 and n_pos >= 2 and s_delta >= -0.02:
        print("  DROP terminality.")
    else:
        print("  KEEP terminality under the default rule. The effect depends on the jewel\n"
              "  selection rule: compare the two tables above before quoting either.")


if __name__ == "__main__":
    main()
