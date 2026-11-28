"""
Core correctness tests.

DESIGN NOTE on what these assert:

Phase 1's test asserted exact score values, which meant every weight tweak
broke the test. That is the wrong coupling: it makes the test a change
detector rather than a correctness check, and it trains you to update expected
values until the test passes, which defeats the point.

These tests assert INVARIANTS and RELATIVE ORDER instead: properties that must
hold for any sane weighting. Exact numeric values are checked only where the
number is derived from a formula we can compute independently.
"""

from __future__ import annotations

import math
from datetime import datetime

from blastradar.alerts.schema import Alert
from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.metrics import evaluate_ranking
from blastradar.graph.edges import EdgeAttributes, EdgeType
from blastradar.graph.model import GraphSnapshot, Node, NodeType
from blastradar.generate.synth import OrgConfig, evolve_org, generate_org
from blastradar.scoring.blast import DECAY, build_index
from blastradar.scoring.fusion import DEFAULT_WEIGHTS, Weights, rank_alerts, score_alert


def _tiny_graph() -> GraphSnapshot:
    """Three-node chain with known costs, so blast scores are hand-computable."""
    g = GraphSnapshot(timestamp=datetime(2026, 8, 1))
    g.add_node(Node("jewel", NodeType.RESOURCE, "Crown Jewel", declared_criticality=1.0))
    g.add_node(Node("mid", NodeType.GROUP, "Mid Group"))
    g.add_node(Node("far", NodeType.USER, "Far User"))
    # mid -> jewel via CAN_READ_DATA, base cost 0.3
    g.add_edge("mid", "jewel", EdgeAttributes(EdgeType.CAN_READ_DATA))
    # far -> mid via MEMBER_OF, base cost 0.0
    g.add_edge("far", "mid", EdgeAttributes(EdgeType.MEMBER_OF))
    return g


def test_edge_cost_ordering():
    """Held privilege must be cheaper than an active technique. This is the
    entire justification for abandoning hop count."""
    member = EdgeAttributes(EdgeType.MEMBER_OF).cost()
    reset = EdgeAttributes(EdgeType.CAN_RESET_PASSWORD).cost()
    rdp = EdgeAttributes(EdgeType.CAN_RDP).cost()
    assert member < reset < rdp
    assert member == 0.0


def test_mfa_raises_cost_and_staleness_lowers_it():
    plain = EdgeAttributes(EdgeType.CAN_RESET_PASSWORD).cost()
    gated = EdgeAttributes(EdgeType.CAN_RESET_PASSWORD, mfa_required=True).cost()
    stale = EdgeAttributes(EdgeType.CAN_RESET_PASSWORD, credential_age_days=900).cost()
    assert gated > plain > stale


def test_blast_score_matches_closed_form():
    """Verify the index against arithmetic done by hand.

    far -> mid (0.0) -> jewel (0.3), criticality 1.0, so seed cost is
    -ln(1.0)/DECAY = 0, total path cost 0.3, and score = exp(-DECAY * 0.3).
    """
    g = _tiny_graph()
    index = build_index(g, {"jewel": 1.0})

    assert math.isclose(index.blast_score["jewel"], 1.0, abs_tol=1e-9)
    assert math.isclose(index.blast_score["mid"], math.exp(-DECAY * 0.3), abs_tol=1e-9)
    assert math.isclose(index.blast_score["far"], math.exp(-DECAY * 0.3), abs_tol=1e-9)
    # far and mid tie because MEMBER_OF is free, which is the intended
    # semantics: holding a group's membership gives you the group's reach.


def test_criticality_scales_blast_score_linearly():
    g = _tiny_graph()
    full = build_index(g, {"jewel": 1.0}).blast_score["mid"]
    half = build_index(g, {"jewel": 0.5}).blast_score["mid"]
    assert math.isclose(half, 0.5 * full, rel_tol=1e-9)


def test_unreachable_nodes_score_zero():
    g = _tiny_graph()
    g.add_node(Node("island", NodeType.USER, "Isolated User"))
    index = build_index(g, {"jewel": 1.0})
    assert index.score_for("island") == 0.0
    assert index.hops_for("island") is None


def test_proximity_breaks_severity_ties():
    """The project's core claim, stated as a test.

    Two alerts, identical severity and identical threat intel. The only
    difference is graph position. The near one must rank first.
    """
    g = _tiny_graph()
    index = build_index(g, {"jewel": 1.0})
    g.add_node(Node("island", NodeType.USER, "Isolated User"))
    index = build_index(g, {"jewel": 1.0})

    alerts = [
        Alert("a-far", "island", "Suspicious PowerShell", severity=0.75, ioc_confidence=0.5),
        Alert("a-near", "mid", "Suspicious PowerShell", severity=0.75, ioc_confidence=0.5),
    ]
    ranked = rank_alerts(alerts, g, index)
    assert ranked[0].alert_id == "a-near"
    assert ranked[0].score > ranked[1].score


def test_ranking_is_deterministic():
    """Non-deterministic ordering would silently corrupt every metric."""
    snapshot = generate_org(OrgConfig(n_users=40, n_devices=30, seed=5))
    index = build_index(snapshot, crown_jewels(LabeledCriticality(), snapshot))
    alerts = [
        Alert(f"a-{i}", f"usr-{i:04d}", "t", severity=0.7, ioc_confidence=0.3)
        for i in range(20)
    ]
    first = [s.alert_id for s in rank_alerts(alerts, snapshot, index)]
    for _ in range(5):
        assert [s.alert_id for s in rank_alerts(alerts, snapshot, index)] == first


def test_explanation_is_consistent_with_score():
    """An explanation that can disagree with its own score is worse than none."""
    g = _tiny_graph()
    index = build_index(g, {"jewel": 1.0})
    a = Alert("a1", "far", "Suspicious activity", severity=0.6, ioc_confidence=0.9)
    scored = score_alert(a, g, index)

    assert "Crown Jewel" in scored.explanation
    assert "threat intel confidence 90%" in scored.explanation
    # The printed arithmetic must actually reproduce the score.
    assert f"= {scored.score:.4f}" in scored.arithmetic


def test_weights_normalise():
    w = Weights(severity=2.0, blast_radius=2.0, ioc_confidence=1.0).normalised()
    assert math.isclose(w.severity + w.blast_radius + w.ioc_confidence, 1.0)
    assert math.isclose(w.severity, 0.4)


def test_zero_blast_weight_falls_back_to_severity_and_ioc():
    """Sanity check on the degenerate case the sensitivity sweep will hit."""
    g = _tiny_graph()
    index = build_index(g, {"jewel": 1.0})
    alerts = [
        Alert("hi-sev", "far", "t", severity=0.9, ioc_confidence=0.1),
        Alert("near", "mid", "t", severity=0.2, ioc_confidence=0.1),
    ]
    w = Weights(severity=1.0, blast_radius=0.0, ioc_confidence=0.0, choke_point_bonus=0.0)
    ranked = rank_alerts(alerts, g, index, w)
    assert ranked[0].alert_id == "hi-sev"


def test_ndcg_rewards_order_precision_recall_would_miss():
    """Demonstrates why the abstract's precision/recall plan was wrong."""
    relevance = {"good": 1.0}
    top = evaluate_ranking(["good"] + [f"n{i}" for i in range(20)], relevance)
    bottom = evaluate_ranking([f"n{i}" for i in range(20)] + ["good"], relevance)
    assert top.ndcg > bottom.ndcg
    assert top.attfp == 1 and bottom.attfp == 21
    # Both rankings retrieve the same single relevant item, so a
    # classification metric would score them identically.


def test_generator_is_reproducible():
    a = generate_org(OrgConfig(seed=99))
    b = generate_org(OrgConfig(seed=99))
    assert a.n_nodes == b.n_nodes and a.n_edges == b.n_edges


def test_timeline_drift_accumulates_privilege():
    """Track 3 precondition: privilege must actually creep over time."""
    base = generate_org(OrgConfig(n_users=100, seed=11))
    later = evolve_org(base, days=90, cfg=OrgConfig(n_users=100, seed=11))
    assert later.timestamp > base.timestamp
    jewels = crown_jewels(LabeledCriticality(), base)
    reach_before = len(build_index(base, jewels).blast_score)
    reach_after = len(build_index(later, jewels).blast_score)
    assert reach_after >= reach_before


# ---------------------------------------------------------------------------
# Track 2 and the exclusivity fix. These assert the MECHANISM established in
# verify_mechanism.py, so if a future change silently breaks the finding, the
# suite catches it rather than the finding quietly becoming false.
# ---------------------------------------------------------------------------


def test_exclusivity_discounts_broadly_reachable_jewels():
    """The measured fix: a jewel everyone can reach must be down-weighted
    RELATIVE to one that few can reach.

    Note the invariant is relative, not absolute. The adjustment renormalises so
    the top jewel retains its original criticality, because callers threshold on
    these values and an absolute discount silently deleted the whole jewel set
    on broadly-reachable topologies. What must hold is that the ratio
    adjusted/plain falls as reachability rises.
    """
    from blastradar.criticality.adjusted import ExclusivityAdjusted

    snapshot = generate_org(OrgConfig(n_users=60, n_devices=40, seed=3))
    plain = LabeledCriticality().score(snapshot)
    adj = ExclusivityAdjusted(LabeledCriticality())
    adjusted = adj.score(snapshot)

    assert adjusted, "adjustment produced an empty map"
    assert all(0.0 < v <= 1.0 for v in adjusted.values())

    # The most-reachable jewel must be discounted relative to the least.
    by_reach = sorted(adj.reach.items(), key=lambda kv: kv[1])
    least, most = by_reach[0][0], by_reach[-1][0]
    if adj.reach[most] > adj.reach[least]:
        assert (adjusted[most] / plain[most]) < (adjusted[least] / plain[least])


def test_exclusivity_ordering_follows_reachability():
    """More reachable must mean more heavily discounted. This is the whole claim."""
    from blastradar.criticality.adjusted import ExclusivityAdjusted

    snapshot = generate_org(OrgConfig(n_users=80, seed=4))
    adj = ExclusivityAdjusted(LabeledCriticality())
    adj.score(snapshot)

    pairs = sorted(adj.reach.items(), key=lambda kv: kv[1])
    if len(pairs) >= 2:
        least, most = pairs[0][0], pairs[-1][0]
        base = LabeledCriticality().score(snapshot)
        ratio_least = adj.score(snapshot)[least] / base[least]
        ratio_most = adj.score(snapshot)[most] / base[most]
        assert ratio_most <= ratio_least


def test_inferred_criticality_finds_the_admin_plane():
    """Inference with no labels at all must still surface privileged identities."""
    from blastradar.criticality.inferred import InferredCriticality

    snapshot = generate_org(OrgConfig(seed=1337))
    inferred = InferredCriticality(seed=0).score(snapshot)
    top = [k for k, _ in sorted(inferred.items(), key=lambda kv: -kv[1])[:5]]
    truth = set(LabeledCriticality().score(snapshot))
    assert len(set(top) & truth) >= 2, f"inference surfaced none of the real jewels: {top}"


def test_recovery_metrics_behave():
    from blastradar.criticality.inferred import evaluate_recovery

    truth = {"a": 1.0, "b": 1.0}
    perfect = evaluate_recovery({"a": 0.9, "b": 0.8}, truth, threshold=0.5)
    assert perfect.precision == 1.0 and perfect.recall == 1.0

    half = evaluate_recovery({"a": 0.9, "c": 0.9}, truth, threshold=0.5)
    assert half.precision == 0.5 and half.recall == 0.5
    assert half.missed == ["b"] and half.spurious == ["c"]


def test_inference_requires_no_labels():
    """Inference must not read declared_criticality, or Track 2 proves nothing."""
    import inspect

    from blastradar.criticality import inferred as inferred_mod

    src = inspect.getsource(inferred_mod.InferredCriticality)
    assert "declared_criticality" not in src, (
        "InferredCriticality reads the labels it is supposed to be inferring"
    )


# ---------------------------------------------------------------------------
# Adaptive gate and temporal velocity. These pin the behaviour that the
# measured findings depend on.
# ---------------------------------------------------------------------------


def test_dispersion_gate_closes_when_all_blast_scores_equal():
    """No variance in the signal means no information, so the gate must shut."""
    from blastradar.scoring.adaptive import measure_dispersion

    g = _tiny_graph()
    index = build_index(g, {"jewel": 1.0})
    # Both alerts on the same entity: blast score identical, CV exactly zero.
    alerts = [
        Alert("a1", "mid", "t", severity=0.8, ioc_confidence=0.1),
        Alert("a2", "mid", "t", severity=0.4, ioc_confidence=0.9),
    ]
    disp = measure_dispersion(alerts, index)
    assert disp.cv == 0.0
    assert disp.gate == 0.0


def test_dispersion_gate_opens_when_blast_scores_spread():
    from blastradar.scoring.adaptive import CV_CEILING, measure_dispersion

    g = _tiny_graph()
    g.add_node(Node("island", NodeType.USER, "Isolated"))
    index = build_index(g, {"jewel": 1.0})
    alerts = [
        Alert("a1", "mid", "t", severity=0.5, ioc_confidence=0.1),
        Alert("a2", "island", "t", severity=0.5, ioc_confidence=0.1),
    ]
    disp = measure_dispersion(alerts, index)
    assert disp.cv > 0.0
    if disp.cv >= CV_CEILING:
        assert disp.gate == 1.0


def test_gated_ranking_degenerates_to_baseline_when_gate_shut():
    """With the gate closed the fused score must reduce to severity plus IOC."""
    from blastradar.scoring.adaptive import rank_alerts_adaptive

    g = _tiny_graph()
    index = build_index(g, {"jewel": 1.0})
    alerts = [
        Alert("low-sev", "mid", "t", severity=0.2, ioc_confidence=0.1),
        Alert("high-sev", "mid", "t", severity=0.9, ioc_confidence=0.1),
    ]
    ranked, disp = rank_alerts_adaptive(alerts, g, index)
    assert disp.gate == 0.0
    assert ranked[0].alert_id == "high-sev"


def test_velocity_detects_a_planted_escalation():
    """Track 3's core claim, as an invariant."""
    from blastradar.graph.model import GraphTimeline
    from blastradar.scoring.temporal import build_velocity_index

    base = generate_org(OrgConfig(n_users=80, seed=17))
    later = evolve_org(base, days=30, cfg=OrgConfig(n_users=80, seed=17))
    later.add_edge("usr-0003", "grp-domain-admins", EdgeAttributes(EdgeType.MEMBER_OF))

    tl = GraphTimeline()
    tl.append(base)
    tl.append(later)

    vel = build_velocity_index(tl, LabeledCriticality())
    assert "usr-0003" in vel.velocity, "planted escalation produced no velocity"
    top = [n for n, _ in vel.movers(3)]
    assert "usr-0003" in top


def test_velocity_ignores_privilege_loss():
    """Only movement TOWARD the jewels is a triage concern."""
    from blastradar.graph.model import GraphTimeline
    from blastradar.scoring.temporal import build_velocity_index

    base = generate_org(OrgConfig(n_users=60, seed=19))
    base.add_edge("usr-0005", "grp-domain-admins", EdgeAttributes(EdgeType.MEMBER_OF))
    later = evolve_org(base, days=30, cfg=OrgConfig(n_users=60, seed=19))

    tl = GraphTimeline()
    tl.append(base)
    tl.append(later)
    vel = build_velocity_index(tl, LabeledCriticality())
    assert all(v > 0 for v in vel.velocity.values())


def test_archetypes_are_structurally_different():
    """Replication is meaningless if the topologies are not actually different."""
    from blastradar.eval.mechanism import reach_fractions
    from blastradar.generate.archetypes import ARCHETYPES, generate

    reaches = {}
    for arch in ARCHETYPES:
        g = generate(arch, OrgConfig(n_users=60, n_devices=40, seed=1337))
        truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
        r = reach_fractions(g, set(truth))
        reaches[arch] = max(r.values()) if r else 0.0

    # flat must be far more reachable than siloed, or the pair proves nothing.
    assert reaches["flat"] > reaches["siloed"] + 0.5, reaches


# ---------------------------------------------------------------------------
# Regression tests for defects found by audit. Each of these encodes a bug that
# was actually present and shipped results.
# ---------------------------------------------------------------------------


def test_staleness_does_not_discount_control_surcharges():
    """A leaked credential does not make an MFA challenge easier to defeat.

    The discount used to apply after surcharges, halving the cost of MFA and
    approval workflows. Measured impact was a 6x blast-score difference on
    PIM-eligible edges.
    """
    from blastradar.graph.edges import MFA_SURCHARGE, PIM_APPROVAL_SURCHARGE

    stale_gated = EdgeAttributes(
        EdgeType.ELIGIBLE_FOR_ROLE,
        mfa_required=True,
        approval_required=True,
        credential_age_days=900,
    ).cost()
    # base 3.0 halved to 1.5, then surcharges at full price.
    assert math.isclose(stale_gated, 1.5 + MFA_SURCHARGE + PIM_APPROVAL_SURCHARGE)
    # Controls must still dominate a stale base cost.
    assert stale_gated > EdgeAttributes(EdgeType.ELIGIBLE_FOR_ROLE).cost()


def test_exclusivity_never_annihilates_the_jewel_set():
    """A universally reachable jewel must be down-weighted, not deleted.

    On the flat archetype every jewel discounted to exactly 0.0, which emptied
    the jewel set, emptied the index, and made the replication harness report a
    verdict computed from a pipeline with no graph term at all.
    """
    from blastradar.criticality.adjusted import ExclusivityAdjusted
    from blastradar.criticality.base import crown_jewels as cj
    from blastradar.generate.archetypes import generate

    g = generate("flat", OrgConfig(n_users=60, n_devices=40, seed=1337))
    adj = ExclusivityAdjusted(LabeledCriticality())
    scored = adj.score(g)
    assert scored, "exclusivity adjustment produced an empty criticality map"
    assert all(v > 0.0 for v in scored.values())
    assert cj(adj, g, threshold=0.2), "no jewels survive thresholding"


def test_unresolved_entities_are_reported_not_silently_scored():
    """An alert on a nonexistent entity used to score 0.55 and look plausible."""
    from blastradar.scoring.fusion import entity_coverage

    g = _tiny_graph()
    index = build_index(g, {"jewel": 1.0})
    alerts = [
        Alert("real", "mid", "t", severity=0.5, ioc_confidence=0.5),
        Alert("ghost", "usr-9999", "t", severity=0.9, ioc_confidence=0.9),
    ]
    coverage, missing = entity_coverage(alerts, g)
    assert math.isclose(coverage, 0.5)
    assert missing == ["usr-9999"]

    scored = score_alert(alerts[1], g, index)
    assert "UNRESOLVED ENTITY" in scored.explanation

    try:
        rank_alerts(alerts, g, index, strict=True)
    except ValueError as exc:
        assert "absent from graph" in str(exc)
    else:
        raise AssertionError("strict mode did not raise on an unresolved entity")


def test_evolve_org_varies_with_seed_offset():
    """Five 'trials' used to be bit-identical, so a single sample was reported
    as a five-trial mean with zero variance."""
    base = generate_org(OrgConfig(n_users=80, seed=23))
    a = evolve_org(base, days=30, cfg=OrgConfig(n_users=80, seed=23), seed_offset=1)
    b = evolve_org(base, days=30, cfg=OrgConfig(n_users=80, seed=23), seed_offset=2)
    same = evolve_org(base, days=30, cfg=OrgConfig(n_users=80, seed=23), seed_offset=1)
    edges = lambda g: {(n.node_id, d) for n in g.nodes() for d, _ in g.out_edges(n.node_id)}
    assert edges(a) != edges(b), "seed_offset had no effect on drift"
    assert edges(a) == edges(same), "same offset must reproduce exactly"


def test_sensitivity_refuses_to_invent_a_verdict():
    """An empty queue used to report 'mean tau=1.000, MODERATELY STABLE'."""
    from blastradar.eval.sensitivity import run_sensitivity

    g = _tiny_graph()
    index = build_index(g, {"jewel": 1.0})
    for bad in ([], [Alert("only", "mid", "t", severity=0.5)]):
        try:
            run_sensitivity(bad, g, index, n_samples=5)
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted a degenerate queue of {len(bad)}")


def test_precision_at_k_uses_k_as_denominator():
    """Short queues used to inflate P@k."""
    res = evaluate_ranking(["a", "b", "c"], {"a": 1.0})
    assert math.isclose(res.precision_at_5, 0.2), res.precision_at_5


def test_conditional_access_is_actually_generated_and_described():
    """The control was declared, costed and weighted, but never set by any
    generator, leaving one third of the revealed-preference claim untestable."""
    from blastradar.graph.edges import describe_edge

    g = generate_org(OrgConfig())
    n_ca = sum(
        1
        for n in g.nodes()
        for _, a in g.out_edges(n.node_id)
        if a.conditional_access
    )
    assert n_ca > 0, "no generated edge carries conditional access"
    desc = describe_edge(EdgeAttributes(EdgeType.CAN_RDP, conditional_access=True))
    assert "conditional access" in desc


def test_one_definition_of_principal():
    """Three modules used to disagree on what a principal was, and their
    'fraction of principals' figures were not comparable."""
    from blastradar.eval.mechanism import principals as mech_principals
    from blastradar.graph.reach import principals as reach_principals

    g = generate_org(OrgConfig(n_users=50, seed=7))
    assert reach_principals(g) == mech_principals(g)


def test_sensitivity_verdict_reports_head_and_deep_order_separately():
    """The verdict used to say only 'UNSTABLE' at 86% top-1 agreement, which
    contradicted the head-stability claim the project actually makes."""
    from blastradar.eval.sensitivity import SensitivityResult

    r = SensitivityResult(400, 0.739, 0.309, 0.425, 0.6, 0.86)
    v = r.verdict()
    assert v.startswith("HEAD STABLE, DEEP ORDER UNSTABLE"), v
    assert "86%" in v and "0.425" in v
    r = SensitivityResult(400, 0.5, 0.1, 0.3, 3.0, 0.40)
    assert r.verdict().startswith("UNSTABLE")


def test_jewel_selection_does_not_flag_most_of_the_estate():
    """O4: the relative rule flagged ~180 of ~440 nodes on flat, because the
    rescale makes a mediocre best node look like 1.0."""
    from blastradar.criticality import select
    from blastradar.criticality.inferred import InferredCriticality
    from blastradar.generate.archetypes import generate

    for arch in ("flat", "siloed"):
        g = generate(arch, OrgConfig(seed=1337))
        sc = InferredCriticality(seed=0)
        scores = sc.score(g)
        assert len(select.relative(sc, scores, 0.6)) > 100  # the bug, still reproducible
        assert len(select.default_jewels(sc, scores)) < 0.06 * g.n_nodes


def test_capped_selection_drops_a_tie_straddling_the_cap():
    """Choosing among identical scores by node ID would be arbitrary."""
    from blastradar.criticality import select

    class S:
        raw = {"a": 0.9, "b": 0.7, "c": 0.7, "d": 0.7}

    scores = {k: v / 0.9 for k, v in S.raw.items()}
    assert set(select.capped(S, scores, 0.5, 2)) == {"a"}
    assert set(select.capped(S, scores, 0.5, 4)) == {"a", "b", "c", "d"}


def _bh_fixture(tmp):
    """A five-object SharpHound-format collection, written to a temp dir."""
    import json, os
    D = "S-1-5-21-1-2-3"
    def doc(kind, data):
        return {"data": data, "meta": {"type": kind, "count": len(data), "version": 6}}
    files = {
        "domains": [{"ObjectIdentifier": D, "Properties": {"name": "LAB.LOCAL", "domain": "LAB.LOCAL"},
                     "Aces": [{"PrincipalSID": D + "-1101", "RightName": "GetChanges"},
                              {"PrincipalSID": D + "-1101", "RightName": "GetChangesAll"},
                              {"PrincipalSID": D + "-1102", "RightName": "GetChanges"}]}],
        "groups": [
            {"ObjectIdentifier": D + "-512", "Properties": {"name": "DOMAIN ADMINS@LAB.LOCAL", "domain": "LAB.LOCAL"},
             "Members": [{"ObjectIdentifier": D + "-1103", "ObjectType": "User"},
                         {"ObjectIdentifier": D + "-9999", "ObjectType": "User"}], "Aces": []},
            {"ObjectIdentifier": "LAB.LOCAL-S-1-5-11", "Properties": {"name": "AUTHENTICATED USERS@LAB.LOCAL", "domain": "LAB.LOCAL"},
             "Members": [], "Aces": []},
        ],
        "users": [
            {"ObjectIdentifier": D + f"-{rid}", "PrimaryGroupSID": None,
             "Properties": {"name": f"U{rid}@LAB.LOCAL", "domain": "LAB.LOCAL",
                            "samaccountname": f"u{rid}"},
             "Aces": ([{"PrincipalSID": "LAB.LOCAL-S-1-5-11", "RightName": "ForceChangePassword"}]
                      if rid == 1103 else [])}
            for rid in (1101, 1102, 1103)
        ],
    }
    for kind, data in files.items():
        with open(os.path.join(tmp, f"x_{kind}.json"), "w", encoding="utf-8") as fh:
            json.dump(doc(kind, data), fh)
    return D


def test_bloodhound_import_semantics():
    """DCSync needs both rights; Authenticated Users membership is implicit;
    references to uncollected objects are counted, not silently dropped."""
    import tempfile
    from blastradar.graph.edges import EdgeType
    from blastradar.ingest.bloodhound import load_bloodhound

    with tempfile.TemporaryDirectory() as tmp:
        D = _bh_fixture(tmp)
        g, rep = load_bloodhound(tmp)
    assert set(rep.jewels) == {D, D + "-512"}
    assert g.edge_attrs(D + "-1101", D).edge_type == EdgeType.GENERIC_ALL   # full DCSync
    assert not g._raw().has_edge(D + "-1102", D)                            # half DCSync
    assert g._raw().has_edge(D + "-1102", "LAB.LOCAL-S-1-5-11")             # implicit
    assert g.edge_attrs("LAB.LOCAL-S-1-5-11", D + "-1103").edge_type == EdgeType.CAN_RESET_PASSWORD
    assert rep.unresolved["member"] == 1


def test_bloodhound_import_any_user_reaches_tier_zero_via_authenticated_users():
    """The realistic misconfiguration: an ACE granted to Authenticated Users on a
    Domain Admin. Every user must then have a path, through the implicit group."""
    import tempfile
    from blastradar.criticality.labeled import LabeledCriticality
    from blastradar.ingest.bloodhound import load_bloodhound

    with tempfile.TemporaryDirectory() as tmp:
        D = _bh_fixture(tmp)
        g, _ = load_bloodhound(tmp)
    idx = build_index(g, crown_jewels(LabeledCriticality(), g, threshold=0.5))
    assert idx.score_for(D + "-1102") > 0
    path = idx.nearest_jewel[D + "-1102"][1]
    assert path[:3] == [D + "-1102", "LAB.LOCAL-S-1-5-11", D + "-1103"], path


def test_incident_aware_inherits_strongest_blast_and_says_so():
    """Off by default; when on, an alert takes its incident's strongest blast
    and the explanation names where it came from."""
    from dataclasses import replace
    g = _tiny_graph()
    g.add_node(Node("island", NodeType.USER, "island"))
    idx = build_index(g, {"jewel": 1.0})
    near, far = "mid", "island"
    assert idx.score_for(far) == 0 < idx.score_for(near)
    a = [Alert("a", far, "t", 0.5, incident_id="i1"), Alert("b", near, "t", 0.5, incident_id="i1")]
    plain = {s.alert_id: s for s in rank_alerts(a, g, idx)}
    aware = {s.alert_id: s for s in rank_alerts(a, g, idx, incident_aware=True)}
    assert plain["a"].components["blast_radius"] == idx.score_for(far)
    assert aware["a"].components["blast_radius"] == idx.score_for(near)
    assert "INHERITED" in aware["a"].explanation
    assert "INHERITED" not in aware["b"].explanation


def test_entity_resolution_forms_and_refusals():
    """Every common name form resolves; IPs and unknowns are refused with a reason."""
    import tempfile
    from blastradar.ingest.bloodhound import load_bloodhound
    from blastradar.ingest.resolve import EntityResolver

    with tempfile.TemporaryDirectory() as tmp:
        D = _bh_fixture(tmp)
        g, _ = load_bloodhound(tmp)
    r = EntityResolver(g)
    want = D + "-1101"
    for form, method in ((want, "sid"), ("U1101@LAB.LOCAL", "upn/email"), ("u1101@lab.local", "upn/email"),
                         ("LAB\\u1101", "netbios"), ("u1101", "bare")):
        got = r.resolve(form)
        assert (got.node_id, got.method) == (want, method), (form, got)
    assert r.resolve("10.1.2.3").method == "unresolved" and "IP" in r.resolve("10.1.2.3").reason
    assert r.resolve("nobody").node_id is None


def test_entity_resolution_refuses_to_guess_across_domains():
    """Regression: bare 'administrator' once mapped to one of three domains'
    accounts because a domainless label was indexed as an exact name."""
    from blastradar.ingest.resolve import EntityResolver

    g = GraphSnapshot(datetime(2026, 1, 1))
    g.add_node(Node("A", NodeType.USER, "ADMINISTRATOR@ONE.LOCAL", tags={"domain": "ONE.LOCAL", "sam": "administrator"}))
    g.add_node(Node("B", NodeType.USER, "ADMINISTRATOR@TWO.LOCAL", tags={"domain": "TWO.LOCAL", "sam": "administrator"}))
    g.add_node(Node("C", NodeType.GROUP, "ADMINISTRATOR"))
    r = EntityResolver(g)
    assert r.resolve("administrator").method == "ambiguous"
    assert r.resolve("administrator", default_domain="TWO.LOCAL").node_id == "B"
    assert r.resolve("ONE\\administrator").node_id == "A"


def _esc1_collection(tmp, *, trusted=True, approval=False, ca_enroll=True):
    import json, os
    D = _bh_fixture(tmp)
    def doc(kind, data):
        return {"data": data, "meta": {"type": kind, "count": len(data), "version": 6}}
    au = "LAB.LOCAL-S-1-5-11"
    files = {
        "certtemplates": [{"ObjectIdentifier": "T1", "Properties": {
            "name": "VULN@LAB.LOCAL", "enrolleesuppliessubject": True, "authenticationenabled": True,
            "requiresmanagerapproval": approval, "authorizedsignatures": 0},
            "Aces": [{"PrincipalSID": au, "RightName": "Enroll"}]}],
        "enterprisecas": [{"ObjectIdentifier": "CA1", "Properties": {
            "name": "CA@LAB.LOCAL", "domainsid": D, "certthumbprint": "AB"},
            "EnabledCertTemplates": [{"ObjectIdentifier": "T1", "ObjectType": "CertTemplate"}],
            "CARegistryData": {"CASecurity": {"Data": (
                [{"PrincipalSID": au, "RightName": "Enroll"}] if ca_enroll else [])}}}],
        "ntauthstores": [{"Properties": {"domainsid": D, "certthumbprints": ["AB" if trusted else "CD"]}}],
    }
    for kind, data in files.items():
        with open(os.path.join(tmp, f"y_{kind}.json"), "w", encoding="utf-8") as fh:
            json.dump(doc(kind, data), fh)
    return D


def test_adcs_esc1_requires_every_condition():
    """ESC1 grants a principal -> domain edge only when the template, the CA,
    NTAuth trust and both enrolment rights all line up."""
    import tempfile
    from blastradar.graph.edges import EdgeType
    from blastradar.ingest.bloodhound import load_bloodhound

    def esc1_edges(**kw):
        with tempfile.TemporaryDirectory() as tmp:
            D = _esc1_collection(tmp, **kw)
            g, _ = load_bloodhound(tmp)
        return D, [(u, v) for u in g.node_ids() for v, a in g.out_edges(u) if a.edge_type == EdgeType.ADCS_ESC1]

    D, e = esc1_edges()
    assert (D + "-1102", D) in e          # any authenticated user, via the implicit group
    for kw in ({"trusted": False}, {"approval": True}, {"ca_enroll": False}):
        assert esc1_edges(**kw)[1] == [], kw


def test_lab_alert_loader_reports_bad_lines_and_maps_severity_words():
    import tempfile, os
    from blastradar.lab import load_alerts, load_truth

    with tempfile.TemporaryDirectory() as tmp:
        a = os.path.join(tmp, "a.jsonl")
        with open(a, "w", encoding="utf-8") as fh:
            fh.write('{"id": "1", "entity": "x", "severity": "High"}\n')
            fh.write('{"id": "2", "entity": "y", "severity": 0.3, "incident": "i9"}\n')
            fh.write('{"id": "1", "entity": "z", "severity": "Low"}\n')      # duplicate id
            fh.write('{"id": "3", "severity": "Low"}\n')                     # no entity
            fh.write('not json\n')
        alerts, rep = load_alerts(a)
        t = os.path.join(tmp, "t.csv")
        with open(t, "w", encoding="utf-8") as fh:
            fh.write("alert_id,relevance\n1,2\n")
        truth = load_truth(t)
    assert [x.severity for x in alerts] == [0.8, 0.3]
    assert alerts[1].incident_id == "i9"
    assert rep.loaded == 2 and len(rep.rejected) == 3
    assert truth == {"1": 2.0}


def test_hayabusa_conversion_csv_and_jsonl():
    """Both output shapes, abbreviated and full level names, service accounts
    falling back to the computer, and the minimum-level filter."""
    import json, os, tempfile
    from blastradar.ingest.hayabusa import convert

    with tempfile.TemporaryDirectory() as tmp:
        c = os.path.join(tmp, "t.csv")
        with open(c, "w", encoding="utf-8") as fh:
            fh.write("Timestamp,Computer,Channel,EventID,Level,RecordID,RuleTitle,Details\n")
            fh.write('2026-12-05 14:03:00.000 +05:30,WS01.lab.local,Sec,4625,med,1,Logon Failure,'
                     '"Type: 3 - NETWORK ¦ TgtUser: jdoe ¦ TgtDom: LAB ¦ SrcIP: 10.0.0.9"\n')
            fh.write('2026-12-05 14:04:00.000 +05:30,DC01.lab.local,Sec,4769,crit,2,Kerberoast,'
                     '"TgtUser: SYSTEM ¦ Svc: MSSQL"\n')
            fh.write('2026-12-05 14:05:00.000 +05:30,WS01.lab.local,Sec,4688,info,3,Proc,"User: jdoe"\n')
        alerts, rep = convert(c, "low")
        j = os.path.join(tmp, "t.jsonl")
        with open(j, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"Timestamp": "2026-12-05 14:06:00.000 +05:30", "Computer": "WS01",
                                 "Level": "high", "RuleTitle": "Shadow creds",
                                 "Details": {"SubjectUserName": "alice", "SubjectDomainName": "LAB"}}) + "\n")
        jalerts, _ = convert(j, "low")
    assert [(x["entity"], x["severity"]) for x in alerts] == [("LAB\\jdoe", "medium"),
                                                              ("DC01.lab.local", "critical")]
    assert rep["skipped: below low"] == 1
    assert jalerts[0]["entity"] == "LAB\\alice" and jalerts[0]["severity"] == "high"
    assert alerts[0]["time"].startswith("2026-12-05T14:03")


def test_make_truth_marks_only_steps_in_the_attack_log():
    import os, subprocess, sys, tempfile, json
    with tempfile.TemporaryDirectory() as tmp:
        D = _bh_fixture(tmp)
        lab = os.path.join(tmp, "lab"); os.makedirs(lab)
        with open(os.path.join(lab, "alerts.jsonl"), "w", encoding="utf-8") as fh:
            for aid, ent, t in (("a1", "LAB\\u1101", "2026-12-05T14:03:00"),
                                ("a2", "u1101", "2026-12-05T15:30:00"),      # outside the window
                                ("a3", "u1102", "2026-12-05T14:04:00")):     # different entity
                fh.write(json.dumps({"id": aid, "entity": ent, "severity": "High", "time": t}) + "\n")
        with open(os.path.join(lab, "attack.csv"), "w", encoding="utf-8") as fh:
            fh.write("start,end,entity,relevance\n2026-12-05T14:00:00,2026-12-05T14:10:00,U1101@LAB.LOCAL,2\n")
        out = os.path.join(lab, "truth.csv")
        res = subprocess.run([sys.executable, "make_truth.py", "--graph", tmp, "--alerts",
                              os.path.join(lab, "alerts.jsonl"), "--attack-log",
                              os.path.join(lab, "attack.csv"), "--out", out],
                             capture_output=True, text=True, env={**os.environ, "PYTHONPATH": "."})
        assert res.returncode == 0, res.stderr
        assert open(out, encoding="utf-8").read() == "alert_id,relevance\na1,2\n"


if __name__ == "__main__":
    import sys
    import traceback

    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"  PASS  {fn.__name__}")
        except Exception:
            failed += 1
            print(f"  FAIL  {fn.__name__}")
            traceback.print_exc()
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
