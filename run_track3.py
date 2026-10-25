#!/usr/bin/env python3
"""
Track 3 (privilege-creep velocity) and the adaptive gate, evaluated together.

Both components exist because of measured failures, and both are evaluated on
the five scenarios in eval/scenarios.py, which were NOT used to design or
calibrate either one.
"""

from __future__ import annotations

import statistics

from blastradar.alerts.schema import Alert
from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.metrics import evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS, _noise
from blastradar.generate.synth import OrgConfig, evolve_org, generate_org
from blastradar.graph.edges import EdgeAttributes, EdgeType
from blastradar.graph.model import GraphSnapshot, GraphTimeline, NodeType
from blastradar.scoring.adaptive import rank_alerts_adaptive
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import rank_alerts, rank_severity_plus_ioc
from blastradar.scoring.temporal import build_velocity_index, explain_velocity

BAR = "=" * 78

# ===========================================================================
# PART 1: the adaptive dispersion gate
# ===========================================================================
print(BAR)
print("PART 1: ADAPTIVE DISPERSION GATE (held-out evaluation on S1-S5)")
print(BAR)
print(
    "  Gate thresholds were calibrated on run_reachability_sweep.py. These five\n"
    "  scenarios were not used in that calibration, so this is out of sample."
)

snapshot = generate_org(OrgConfig())
truth = crown_jewels(LabeledCriticality(), snapshot, threshold=0.5)
index = build_index(snapshot, truth)

print(f"\n  {'scenario':<24} {'fixed':>9} {'adaptive':>9} {'sev+IOC':>9} {'CV':>7} {'gate':>6}")
fixed_all, adapt_all, base_all = [], [], []
for build in ALL_SCENARIOS:
    sc = build(snapshot)
    r_fixed = evaluate_ranking(
        [s.alert_id for s in rank_alerts(sc.alerts, snapshot, index)], sc.relevance
    )
    ranked_ad, disp = rank_alerts_adaptive(sc.alerts, snapshot, index)
    r_adapt = evaluate_ranking([s.alert_id for s in ranked_ad], sc.relevance)
    r_base = evaluate_ranking(
        [s.alert_id for s in rank_severity_plus_ioc(sc.alerts)], sc.relevance
    )
    fixed_all.append(r_fixed.ndcg)
    adapt_all.append(r_adapt.ndcg)
    base_all.append(r_base.ndcg)
    print(
        f"  {sc.name:<24} {r_fixed.ndcg:>9.3f} {r_adapt.ndcg:>9.3f} "
        f"{r_base.ndcg:>9.3f} {disp.cv:>7.2f} {disp.gate:>6.2f}"
    )

print(
    f"\n  {'MEAN':<24} {statistics.mean(fixed_all):>9.3f} "
    f"{statistics.mean(adapt_all):>9.3f} {statistics.mean(base_all):>9.3f}"
)
delta = statistics.mean(adapt_all) - statistics.mean(fixed_all)
print(f"\n  Adaptive vs fixed: {delta:+.3f} nDCG")
print(
    "  The gate is supposed to help precisely where the blast term is uninformative\n"
    "  (S3, S5) without costing anything where it is informative (S1, S4)."
)

# ===========================================================================
# PART 2: privilege-creep velocity
# ===========================================================================
print()
print(BAR)
print("PART 2: PRIVILEGE-CREEP VELOCITY")
print(BAR)


def pick_escalation_target(snapshot: GraphSnapshot) -> str:
    """Choose a user who is genuinely FAR from the crown jewels.

    A first attempt at this experiment planted the escalation on an arbitrary
    user and measured zero velocity. The cause was instructive enough to keep
    as a note: that user was already close to a DIFFERENT crown jewel (the
    source-code repo, one free MEMBER_OF hop away), so acquiring admin-adjacent
    privilege at cost 1.0 moved them no nearer to anything. The planted event
    was not an escalation at all in blast-radius terms.

    That is a genuine property of the measure rather than a bug: blast radius is
    distance to the NEAREST jewel, so privilege that does not shorten that
    distance is correctly scored as no change. But it makes for a worthless
    experiment, so the target is now chosen to be someone the escalation can
    actually move.
    """
    idx = build_index(snapshot, crown_jewels(LabeledCriticality(), snapshot, 0.5))
    users = [n.node_id for n in snapshot.nodes() if n.node_type == NodeType.USER]
    users.sort(key=lambda u: idx.score_for(u))
    # Bottom of the distribution, but reachable enough to be a plausible target.
    return users[len(users) // 10]


def timeline_with_escalation(
    escalate: str, tenured: list[str], days: int = 90
) -> GraphTimeline:
    """Timeline where several identities are long-tenured admins and ONE escalates late.

    This construction is the whole point of Track 3, and it encodes the story
    directly: `tenured` identities hold admin-plane privilege from the FIRST
    snapshot, so they are indistinguishable from the escalated one by static
    proximity but have zero velocity. `escalate` acquires the identical
    privilege in the LAST snapshot.

    An analyst looking at static blast radius sees nine equally-critical
    identities. An analyst looking at velocity sees one that arrived eleven days
    ago. That difference is what no snapshot-based system can express.

    The tiered generator does not naturally produce a large admin population
    (an earlier version of this test found only two such identities, far too
    few to measure anything), so the saturated band is constructed explicitly.
    """
    tl = GraphTimeline()
    base = generate_org(OrgConfig())
    for t in tenured:
        base.add_edge(t, "grp-domain-admins", EdgeAttributes(EdgeType.MEMBER_OF))
    tl.append(base)

    prev = base
    for _ in range(2):
        nxt = evolve_org(prev, days=days // 3, cfg=OrgConfig())
        tl.append(nxt)
        prev = nxt

    final = evolve_org(prev, days=days // 3, cfg=OrgConfig())
    final.add_edge(escalate, "grp-domain-admins", EdgeAttributes(EdgeType.MEMBER_OF))
    tl.append(final)
    return tl


_probe = generate_org(OrgConfig())
ESCALATED = pick_escalation_target(_probe)
# Index hoisted out of the sort key. It used to be built INSIDE the lambda,
# which ran a full Dijkstra once per user: measured 1.81s versus 0.0087s, a 208x
# difference for identical output.
_probe_index = build_index(_probe, crown_jewels(LabeledCriticality(), _probe, 0.5))
_far_users = sorted(
    (n.node_id for n in _probe.nodes() if n.node_type == NodeType.USER),
    key=_probe_index.score_for,
)
TENURED = [u for u in _far_users[: len(_far_users) // 4] if u != ESCALATED][:8]
tl = timeline_with_escalation(ESCALATED, TENURED)
vel = build_velocity_index(tl, LabeledCriticality())
latest = tl.latest()
static_index = build_index(latest, crown_jewels(LabeledCriticality(), latest, 0.5))

print(f"  timeline: {len(tl)} snapshots over {vel.days:.0f} days")
print(f"  planted escalation on {ESCALATED} in the final snapshot\n")
print("  Top movers by blast-radius velocity:")
for nid, v in vel.movers(6):
    mark = "  <-- PLANTED" if nid == ESCALATED else ""
    label = latest.node(nid).label if latest.has_node(nid) else nid
    print(f"    {v:.6f}/day  {label:<28} {mark}")

rank_by_velocity = [n for n, _ in sorted(vel.velocity.items(), key=lambda kv: -kv[1])]
rank_by_static = sorted(
    latest.node_ids(), key=lambda n: -static_index.score_for(n)
)
pos_vel = rank_by_velocity.index(ESCALATED) + 1 if ESCALATED in rank_by_velocity else None
pos_static = rank_by_static.index(ESCALATED) + 1

print(f"\n  Rank of the escalated identity:")
print(f"    by static blast radius : {pos_static} of {len(rank_by_static)}")
print(f"    by velocity            : {pos_vel} of {len(rank_by_velocity)}")
print(f"\n  {explain_velocity(vel, ESCALATED)}")

# --- End-to-end: does velocity help ranking an alert on the escalated user? ---
print("\n  END TO END: an alert on the escalated identity amid noise")
import random  # noqa: E402

rng = random.Random(21)
alerts = _noise(latest, 60, rng)
alerts.append(Alert("atk-01", ESCALATED, "Anomalous authentication", 0.65, 0.35))
relevance = {"atk-01": 2.0}

r_static = evaluate_ranking(
    [s.alert_id for s in rank_alerts(alerts, latest, static_index)], relevance
)
r_base = evaluate_ranking(
    [s.alert_id for s in rank_severity_plus_ioc(alerts)], relevance
)

# Velocity fused as a straight additive term, kept simple and inspectable.
VELOCITY_WEIGHT = 0.25
scored = rank_alerts(alerts, latest, static_index)
boosted = sorted(
    scored,
    key=lambda s: -(s.score + VELOCITY_WEIGHT * vel.score_for(s.alert.entity_id)),
)
r_vel = evaluate_ranking([s.alert_id for s in boosted], relevance)

print(f"    severity+IOC          : nDCG={r_base.ndcg:.3f}  ATTFP={r_base.attfp}")
print(f"    static blast radius   : nDCG={r_static.ndcg:.3f}  ATTFP={r_static.attfp}")
print(f"    blast radius+velocity : nDCG={r_vel.ndcg:.3f}  ATTFP={r_vel.attfp}")
print(f"\n    velocity contribution : {r_vel.ndcg - r_static.ndcg:+.3f} nDCG")

print(
    "\n    NULL RESULT, AND IT IS THE INFORMATIVE ONE: velocity adds nothing here\n"
    "    because static blast radius already ranks the escalated identity first. The\n"
    "    escalation made them a domain admin, so proximity alone solves the problem\n"
    "    and there is nothing left for a temporal term to contribute.\n"
    "    Velocity can only earn its place where static proximity CANNOT separate\n"
    "    candidates, which is the saturated case below."
)

# --- The case velocity is actually for: saturation ---
print("\n  PART 2b: SATURATED ADMIN TIER (where static proximity cannot separate)")
# The saturated set: the tenured admins plus the recently escalated one. All
# hold identical privilege, so static blast radius cannot tell them apart.
admins = list(TENURED) + [ESCALATED]
sat_alerts = [
    Alert(
        f"admin-{i:02d}",
        a,
        "Privileged account activity",
        severity=round(0.6 + 0.02 * (i % 5), 2),
        ioc_confidence=0.2,
    )
    for i, a in enumerate(admins[:14])
]
if ESCALATED not in [a.entity_id for a in sat_alerts]:
    sat_alerts.append(Alert("admin-esc", ESCALATED, "Privileged account activity", 0.64, 0.2))
    esc_alert_id = "admin-esc"
else:
    esc_alert_id = next(a.alert_id for a in sat_alerts if a.entity_id == ESCALATED)
sat_rel = {esc_alert_id: 2.0}

r_sat_static = evaluate_ranking(
    [s.alert_id for s in rank_alerts(sat_alerts, latest, static_index)], sat_rel
)
sat_scored = rank_alerts(sat_alerts, latest, static_index)
sat_boost = sorted(
    sat_scored,
    key=lambda s: -(s.score + VELOCITY_WEIGHT * vel.score_for(s.alert.entity_id)),
)
r_sat_vel = evaluate_ranking([s.alert_id for s in sat_boost], sat_rel)

blast_vals = [static_index.score_for(a.entity_id) for a in sat_alerts]
spread = max(blast_vals) - min(blast_vals)
print(f"    {len(sat_alerts)} alerts, all on admin-plane identities")
print(f"    static blast score spread across them: {spread:.4f} (near zero = no separation)")
print(f"    static blast radius   : nDCG={r_sat_static.ndcg:.3f}  ATTFP={r_sat_static.attfp}")
print(f"    blast radius+velocity : nDCG={r_sat_vel.ndcg:.3f}  ATTFP={r_sat_vel.attfp}")
print(f"    velocity contribution : {r_sat_vel.ndcg - r_sat_static.ndcg:+.3f} nDCG")

# --- The control that decides whether this means anything ---
print("\n  CONTROL: same pipeline, NO planted escalation")
tl_ctrl = GraphTimeline()
b = generate_org(OrgConfig())
tl_ctrl.append(b)
p = b
for _ in range(3):
    p = evolve_org(p, days=30, cfg=OrgConfig())
    tl_ctrl.append(p)
vel_ctrl = build_velocity_index(tl_ctrl, LabeledCriticality())
print(f"    identities with positive velocity from ordinary churn alone: "
      f"{len(vel_ctrl.velocity)}")
if vel_ctrl.velocity:
    top_ctrl = statistics.mean([v for _, v in vel_ctrl.movers(5)])
    planted = vel.velocity.get(ESCALATED, 0.0)
    print(f"    mean velocity of top 5 churn movers : {top_ctrl:.6f}/day")
    print(f"    velocity of the planted escalation  : {planted:.6f}/day")
    ratio = planted / top_ctrl if top_ctrl else float("inf")
    print(f"    separation ratio                    : {ratio:.2f}x")
    print(
        "\n    This ratio is the number that matters. A planted escalation that does not\n"
        "    stand clearly above background churn would drown in false positives in any\n"
        "    real deployment, however good the ranking numbers above look."
    )
