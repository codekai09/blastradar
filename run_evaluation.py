#!/usr/bin/env python3
"""
Full evaluation run: build org, index, rank every scenario against two
baselines, and report results without filtering the unfavourable ones.

Usage:  python3 run_evaluation.py
"""

from __future__ import annotations

import statistics

from blastradar.criticality.adjusted import ExclusivityAdjusted
from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality, NoisyLabeledCriticality
from blastradar.eval.metrics import compare, evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS
from blastradar.eval.sensitivity import run_sensitivity
from blastradar.generate.synth import OrgConfig, generate_org
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import (
    DEFAULT_WEIGHTS,
    rank_alerts,
    rank_severity_only,
    rank_severity_plus_ioc,
)

BAR = "=" * 78


def main() -> None:
    cfg = OrgConfig()
    snapshot = generate_org(cfg)

    print(BAR)
    print("BLASTRADAR EVALUATION")
    print(BAR)
    print(f"Synthetic org: {snapshot.n_nodes} nodes, {snapshot.n_edges} edges, seed={cfg.seed}")

    scorer = LabeledCriticality()
    jewels = crown_jewels(scorer, snapshot, threshold=0.5)
    index = build_index(snapshot, jewels)

    print(f"Crown jewels ({len(jewels)}): {', '.join(sorted(jewels))}")
    top_choke = sorted(index.choke_score.items(), key=lambda kv: -kv[1])[:5]
    print("Top choke points (share of principals' jewel paths crossing them):")
    for nid, sc in top_choke:
        label = snapshot.node(nid).label if snapshot.has_node(nid) else nid
        print(f"    {sc * 100:5.1f}%  {label}")

    print()
    print(BAR)
    print("PER-SCENARIO RESULTS  (vs severity-only, and vs severity+IOC)")
    print(BAR)

    wins = losses = ties = 0

    for build in ALL_SCENARIOS:
        sc = build(snapshot)
        ranked_br = [s.alert_id for s in rank_alerts(sc.alerts, snapshot, index, DEFAULT_WEIGHTS)]
        ranked_sev = [s.alert_id for s in rank_severity_only(sc.alerts)]
        ranked_ioc = [s.alert_id for s in rank_severity_plus_ioc(sc.alerts)]

        r_br = evaluate_ranking(ranked_br, sc.relevance)
        r_sev = evaluate_ranking(ranked_sev, sc.relevance)
        r_ioc = evaluate_ranking(ranked_ioc, sc.relevance)

        d_sev = compare(r_sev, r_br)
        d_ioc = compare(r_ioc, r_br)

        verdict_val = d_sev["ndcg"]
        if verdict_val > 0.02:
            verdict, sym = "WIN", "+"
            wins += 1
        elif verdict_val < -0.02:
            verdict, sym = "LOSS", "-"
            losses += 1
        else:
            verdict, sym = "TIE", "="
            ties += 1

        print(f"\n[{sym}] {sc.name}  ({len(sc.alerts)} alerts, {r_br.n_relevant} true positives)")
        print(f"    {sc.description}")
        print(f"    Pre-registered expectation: {sc.expectation}")
        print(f"      severity-only  : {r_sev.summary()}")
        print(f"      severity+IOC   : {r_ioc.summary()}")
        print(f"      BlastRadar     : {r_br.summary()}")
        print(
            f"      delta vs sev   : nDCG {d_sev['ndcg']:+.3f}   "
            f"ATTFP {_fmt_attfp(d_sev['attfp_delta'])}"
        )
        print(
            f"      delta vs sev+IOC: nDCG {d_ioc['ndcg']:+.3f}   "
            f"ATTFP {_fmt_attfp(d_ioc['attfp_delta'])}"
        )
        print(f"      OUTCOME: {verdict}")

    print()
    print(BAR)
    print(f"TALLY vs severity-only:  {wins} win / {ties} tie / {losses} loss")
    print(BAR)

    # ------------------------------------------------------------------
    # Inventory-quality degradation.
    #
    # An earlier version of this swept a single scenario at a single seed with
    # label jitter enabled, and produced a non-monotonic curve that looked like
    # "fewer labels is better". That was two confounds stacked: jitter pushed
    # extra nodes over the jewel threshold so the 0%-drop condition was not a
    # clean baseline, and one seed on one scenario happened to collapse the
    # jewel set onto that scenario's target. See diagnose_degradation.py.
    #
    # Corrected: jitter off, averaged over 20 seeds and all five scenarios.
    # ------------------------------------------------------------------
    print("\nINVENTORY DEGRADATION (20 seeds x 5 scenarios, drop only, no jitter)")
    print(f"    {'drop':>5}  {'jewels':>6}  {'mean nDCG@10':>13}  {'stdev':>6}  {'mean ATTFP':>10}")
    s1 = ALL_SCENARIOS[0](snapshot)
    for drop in (0.0, 0.25, 0.5, 0.75, 1.0):
        ndcgs: list[float] = []
        attfps: list[float] = []
        counts: list[int] = []
        for seed in range(20):
            noisy = NoisyLabeledCriticality(drop_rate=drop, jitter=0.0, seed=seed)
            j = crown_jewels(noisy, snapshot, threshold=0.5)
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
            f"    {drop:>5.0%}  {statistics.mean(counts):>6.1f}  "
            f"{statistics.mean(ndcgs):>13.3f}  {statistics.pstdev(ndcgs):>6.3f}  "
            f"{statistics.mean(attfps):>10.1f}"
        )
    print(
        "    NOTE: this curve rises as labels are dropped. That is NOT 'labels hurt'.\n"
        "    It is driven by WHICH jewels survive, not how many: broadly-reachable\n"
        "    jewels flatten the blast-radius distribution and lower its dispersion.\n"
        "    Current account: run_reachability_sweep.py (blast-score CV vs nDCG).\n"
        "    Superseded monotonic account (r = -0.952): verify_mechanism.py, kept\n"
        "    for the record. Fix: criticality/adjusted.py."
    )

    # ------------------------------------------------------------------
    # The fix, applied.
    # ------------------------------------------------------------------
    print("\nEXCLUSIVITY ADJUSTMENT (same labels, reachability-discounted)")
    adj = ExclusivityAdjusted(LabeledCriticality())
    j_adj = crown_jewels(adj, snapshot, threshold=0.3)
    idx_adj = build_index(snapshot, j_adj)
    for label, idx_ in (("unadjusted", index), ("adjusted", idx_adj)):
        _scens = [b(snapshot) for b in ALL_SCENARIOS]
        nd = [
            evaluate_ranking(
                [s.alert_id for s in rank_alerts(sc_.alerts, snapshot, idx_)],
                sc_.relevance,
            ).ndcg
            for sc_ in _scens
        ]
        print(f"    {label:<12} mean nDCG@10 = {statistics.mean(nd):.3f}")

    # ------------------------------------------------------------------
    # Weight sensitivity. Converts "why 0.35?" from a shrug into a result.
    # ------------------------------------------------------------------
    print("\n" + BAR)
    print("WEIGHT SENSITIVITY  (400 weightings sampled uniformly from the simplex)")
    print(BAR)
    sens = run_sensitivity(s1.alerts, snapshot, index, n_samples=400)
    print(f"    {sens.summary()}")
    print(f"    Mean shift in the default top-1 alert's position: {sens.mean_top1_shift:.1f}")
    print(f"\n    VERDICT: {sens.verdict()}")

    # ------------------------------------------------------------------
    # A single fully worked score, so the arithmetic can be checked by hand.
    # ------------------------------------------------------------------
    print("\n" + BAR)
    print("WORKED EXAMPLE (verify this with a calculator before any interview)")
    print(BAR)
    s1_ranked = rank_alerts(s1.alerts, snapshot, index)
    for pos, s in enumerate(s1_ranked[:3], start=1):
        print(f"\n  #{pos}  {s.alert_id}  score={s.score:.4f}")
        print(f"      {s.alert.title}  on  {s.alert.entity_id}")
        print(f"      why : {s.explanation}")
        print(f"      math: {s.arithmetic}")


def _fmt_attfp(v: float | None) -> str:
    if v is None:
        return "n/a"
    return f"{v:+.0f} positions ({'better' if v < 0 else 'worse' if v > 0 else 'same'})"


if __name__ == "__main__":
    main()
