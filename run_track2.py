#!/usr/bin/env python3
"""Track 2 evaluation: can criticality be inferred instead of labelled?

Two questions, in order:
  1. Does structural inference recover the labelled crown-jewel set?
  2. Does end-to-end alert ranking survive using inferred criticality?

Question 2 is the one that matters. Perfect recovery would be nice, but the
system only needs criticality to be good enough to rank alerts, and those are
different bars.
"""

from __future__ import annotations

import statistics

from blastradar.criticality.base import crown_jewels
from blastradar.criticality.inferred import InferredCriticality, evaluate_recovery
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.metrics import evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS
from blastradar.generate.synth import OrgConfig, generate_org
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import rank_alerts, rank_severity_plus_ioc

BAR = "=" * 78


def main() -> None:
    snapshot = generate_org(OrgConfig())
    truth = crown_jewels(LabeledCriticality(), snapshot, threshold=0.5)

    scorer = InferredCriticality(seed=0)
    inferred_all = scorer.score(snapshot)

    print(BAR)
    print("TRACK 2: INFERRED CRITICALITY")
    print(BAR)
    print(f"Org: {snapshot.n_nodes} nodes. Ground-truth jewels: {len(truth)}")

    print("\nQ1. RECOVERY OF THE LABELLED JEWEL SET")
    print(f"  {'threshold':>9}  {'result':<60}")
    best = None
    for th in (0.3, 0.4, 0.5, 0.6, 0.7):
        rec = evaluate_recovery(inferred_all, truth, threshold=th)
        print(f"  {th:>9.1f}  {rec.summary()}")
        if best is None or rec.f1 > best[1].f1:
            best = (th, rec)

    th, rec = best
    print(f"\n  Best F1 at threshold {th}: {rec.summary()}")
    print(f"    Missed (real jewels inference failed to find): {rec.missed}")
    print(f"    Spurious (flagged but not labelled)          : {rec.spurious[:8]}")

    print("\n  Top 10 nodes by inferred criticality, with signal breakdown:")
    ranked = sorted(inferred_all.items(), key=lambda kv: -kv[1])[:10]
    for nid, val in ranked:
        mark = "TRUE-JEWEL" if nid in truth else "          "
        label = snapshot.node(nid).label if snapshot.has_node(nid) else nid
        print(f"    {val:.3f} {mark}  {label:<28} {scorer.traces[nid].explain()}")

    # ------------------------------------------------------------------
    print("\n" + BAR)
    print("Q2. END-TO-END RANKING: INFERRED vs LABELLED vs NO GRAPH")
    print(BAR)

    idx_lab = build_index(snapshot, truth)
    idx_inf = build_index(snapshot, {k: v for k, v in inferred_all.items() if v >= th})

    rows = []
    for build in ALL_SCENARIOS:
        sc = build(snapshot)
        r_lab = evaluate_ranking(
            [s.alert_id for s in rank_alerts(sc.alerts, snapshot, idx_lab)], sc.relevance
        )
        r_inf = evaluate_ranking(
            [s.alert_id for s in rank_alerts(sc.alerts, snapshot, idx_inf)], sc.relevance
        )
        r_base = evaluate_ranking(
            [s.alert_id for s in rank_severity_plus_ioc(sc.alerts)], sc.relevance
        )
        rows.append((sc.name, r_lab, r_inf, r_base))

    print(f"\n  {'scenario':<24} {'labelled':>18} {'inferred':>18} {'sev+IOC':>18}")
    print(f"  {'':<24} {'nDCG / ATTFP':>18} {'nDCG / ATTFP':>18} {'nDCG / ATTFP':>18}")
    for name, lab, inf, base in rows:
        print(
            f"  {name:<24} {lab.ndcg:>9.3f} /{_a(lab.attfp):>7} "
            f"{inf.ndcg:>9.3f} /{_a(inf.attfp):>7} "
            f"{base.ndcg:>9.3f} /{_a(base.attfp):>7}"
        )

    m_lab = statistics.mean(r.ndcg for _, r, _, _ in rows)
    m_inf = statistics.mean(r.ndcg for _, _, r, _ in rows)
    m_base = statistics.mean(r.ndcg for _, _, _, r in rows)
    a_lab = statistics.mean(r.attfp for _, r, _, _ in rows if r.attfp)
    a_inf = statistics.mean(r.attfp for _, _, r, _ in rows if r.attfp)
    a_base = statistics.mean(r.attfp for _, _, _, r in rows if r.attfp)

    print(f"\n  {'MEAN':<24} {m_lab:>9.3f} /{a_lab:>7.1f} {m_inf:>9.3f} /{a_inf:>7.1f} "
          f"{m_base:>9.3f} /{a_base:>7.1f}")

    print(
        f"\n  Cost of dropping the inventory: nDCG {m_inf - m_lab:+.3f}, "
        f"ATTFP {a_inf - a_lab:+.1f} positions."
    )
    print(
        "  Read this as: how much does the approach lose when it stops being handed\n"
        "  an asset inventory that no real organisation actually maintains?"
    )

    # ------------------------------------------------------------------
    # Q3: is the Protection signal actually doing anything?
    #
    # This is the claim Track 2 is built on: that defensive investment reveals
    # value. It carries the largest weight (0.35). An audit found it produced a
    # non-zero value for only 4 of 458 nodes, which would make the headline
    # claim decorative rather than load-bearing. Ablation settles it.
    # ------------------------------------------------------------------
    print("\n" + BAR)
    print("Q3. SIGNAL ABLATION: is the revealed-preference claim load-bearing?")
    print(BAR)

    import blastradar.criticality.inferred as inf_mod

    n_gated = sum(
        1
        for n in snapshot.nodes()
        for _, a in snapshot.out_edges(n.node_id)
        if a.mfa_required or a.approval_required or a.conditional_access
    )
    n_protected = sum(1 for t in scorer.traces.values() if t.protection > 0)
    print(f"  Edges carrying any control : {n_gated} of {snapshot.n_edges}")
    print(f"  Nodes with protection > 0  : {n_protected} of {snapshot.n_nodes}")

    originals = (
        inf_mod.W_PROTECTION,
        inf_mod.W_EXCLUSIVITY,
        inf_mod.W_TERMINALITY,
        inf_mod.W_AUTHORITY,
        inf_mod.W_GUARDEDNESS,
    )
    names = ("protection", "exclusivity", "terminality", "authority", "guardedness")
    attrs = ("W_PROTECTION", "W_EXCLUSIVITY", "W_TERMINALITY", "W_AUTHORITY", "W_GUARDEDNESS")

    # Ablate on EVERY topology, not just this one. A signal that looks inert on
    # one org may simply have no support there; a signal inert on all of them is
    # dead weight. Deciding to simplify the model on a single topology would be
    # fitting to that topology.
    from blastradar.generate.archetypes import ARCHETYPES, generate

    print(f"\n  {'signal removed':<14}", end="")
    for arch in ARCHETYPES:
        print(f"{arch:>11}", end="")
    print(f"{'mean':>9}")

    deltas: dict[str, list[float]] = {n: [] for n in names}
    for name, attr in zip(names, attrs):
        print(f"  {name:<14}", end="")
        for arch in ARCHETYPES:
            g = generate(arch, OrgConfig())
            t = crown_jewels(LabeledCriticality(), g, threshold=0.5)
            base = evaluate_recovery(InferredCriticality(seed=0).score(g), t, th).f1
            saved = getattr(inf_mod, attr)
            setattr(inf_mod, attr, 0.0)
            try:
                f1 = evaluate_recovery(InferredCriticality(seed=0).score(g), t, th).f1
            finally:
                setattr(inf_mod, attr, saved)
            d = f1 - base
            deltas[name].append(d)
            print(f"{d:>+11.3f}", end="")
        print(f"{statistics.mean(deltas[name]):>+9.3f}")

    zero_weight = [n for n, a in zip(names, attrs) if getattr(inf_mod, a) == 0.0]
    inert = [n for n, ds in deltas.items()
             if all(abs(d) < 1e-9 for d in ds) and n not in zero_weight]
    live = [n for n in names if n not in inert and n not in zero_weight]
    print(f"\n  Load-bearing signals : {', '.join(live)}")
    print(f"  Inert on every topology: {', '.join(inert) if inert else 'none'}")
    if zero_weight:
        print(f"  Already weighted 0.0 (ablation is a no-op, not evidence): "
              f"{', '.join(zero_weight)}")
    if inert:
        dead_weight = sum(
            getattr(inf_mod, a) for n, a in zip(names, attrs) if n in inert
        )
        print(
            f"\n  {dead_weight:.2f} of the signal weight is doing nothing on ANY topology.\n"
            "  Those signals are retained in the code but should be reported as inert\n"
            "  rather than presented as part of the method. Removing them outright is\n"
            "  tempting and premature: 'contributes nothing on four synthetic orgs' is\n"
            "  not 'contributes nothing', and the honest move is to say which signals\n"
            "  earned their place and which did not."
        )
    print(
        "\n  A signal whose removal costs nothing is not contributing, whatever weight\n"
        "  it carries. Protection ablating to a large negative delta is what makes the\n"
        "  revealed-preference claim load-bearing rather than a rationalisation."
    )


def _a(v: int | None) -> str:
    return "n/a" if v is None else str(v)


if __name__ == "__main__":
    main()
