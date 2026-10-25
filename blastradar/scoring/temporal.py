"""
Track 3: privilege-creep velocity.

DESIGN NOTE (this is the part the commercial tools are not doing):

Every attack-path system in production, including BloodHound Enterprise and
Microsoft Exposure Management, computes on a STATIC SNAPSHOT. They answer "how
close is this identity to the crown jewels right now?" Nobody asks "how fast did
it get there?"

That second question is different and arguably more useful for triage, because
of a simple asymmetry: an identity that has held domain-adjacent privilege for
three years is probably a DBA doing their job. An identity that acquired the
same privilege eleven days ago is either a legitimate role change, which the
service desk can confirm in thirty seconds, or an attacker consolidating access.
Static proximity scores those two identically. Velocity does not.

THE MEASURE

For each entity, blast-radius velocity is the change in blast score per day
across a time window:

    velocity(v) = (blast_t1(v) - blast_t0(v)) / days(t1 - t0)

Positive velocity means the entity is moving CLOSER to the crown jewels, which
happens through privilege grants, group nesting, new sessions, or credential
ageing. Only positive velocity is scored: an identity losing privilege is not a
triage concern.

WHY THIS IS NOT JUST "DETECT PERMISSION CHANGES"

An audit log already tells you a group membership changed. What it cannot tell
you is whether that change MATTERED, because a membership grant is only
significant in the context of what it transitively unlocks. Adding someone to a
group that happens to nest three levels up into an admin group is one audit
event that looks identical to adding them to a book club. Velocity measures the
consequence rather than the event, which is precisely what an audit log cannot
do and what a graph can.

HONEST LIMITATION, STATED UP FRONT

This is evaluated on synthetic drift produced by `evolve_org`, which grants
memberships at a fixed random rate. Real organisational churn is bursty and
correlated (reorgs, onboarding waves, project spin-ups), and a burst of
legitimate grants would produce exactly the velocity signature this scores as
suspicious. Nothing here establishes the false-positive rate under realistic
churn, and no claim about detection performance should be made until it does.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..criticality.base import CriticalityScorer, crown_jewels
from ..graph.model import GraphTimeline
from .blast import build_index


@dataclass
class VelocityIndex:
    """Rate of change in blast radius per entity across a window."""

    velocity: dict[str, float] = field(default_factory=dict)
    delta: dict[str, float] = field(default_factory=dict)
    days: float = 0.0
    #: Normalised to [0, 1] against the fastest mover, for fusion.
    normalised: dict[str, float] = field(default_factory=dict)

    def score_for(self, node_id: str) -> float:
        return self.normalised.get(node_id, 0.0)

    def movers(self, top: int = 10) -> list[tuple[str, float]]:
        return sorted(self.velocity.items(), key=lambda kv: -kv[1])[:top]


def build_velocity_index(
    timeline: GraphTimeline,
    scorer: CriticalityScorer,
    threshold: float = 0.5,
) -> VelocityIndex:
    """Compare the first and last snapshots in the timeline.

    Deliberately uses endpoints rather than a fitted slope across all
    snapshots. A regression would be more statistically respectable and would
    also smooth away the thing we care about: a single sharp escalation event.
    Endpoint difference preserves it.
    """
    snaps = list(timeline)
    if len(snaps) < 2:
        return VelocityIndex()

    first, last = snaps[0], snaps[-1]
    days = max(1e-9, (last.timestamp - first.timestamp).total_seconds() / 86400.0)

    # Crown jewels are resolved on the LATEST snapshot and held fixed across
    # both, so the measured change is entity movement rather than a moving
    # target. Recomputing jewels per snapshot would confound the two.
    jewels = crown_jewels(scorer, last, threshold)
    idx_first = build_index(first, {j: c for j, c in jewels.items() if first.has_node(j)})
    idx_last = build_index(last, jewels)

    out = VelocityIndex(days=days)
    for node_id in last.node_ids():
        before = idx_first.score_for(node_id) if first.has_node(node_id) else 0.0
        after = idx_last.score_for(node_id)
        d = after - before
        if d > 1e-9:  # only movement TOWARD the jewels is a triage concern
            out.delta[node_id] = d
            out.velocity[node_id] = d / days

    peak = max(out.velocity.values(), default=0.0)
    if peak > 0:
        out.normalised = {k: v / peak for k, v in out.velocity.items()}
    return out


def explain_velocity(index: VelocityIndex, node_id: str) -> str:
    v = index.velocity.get(node_id)
    if not v:
        return "no increase in blast radius over the window"
    return (
        f"blast radius rose {index.delta[node_id]:.3f} over {index.days:.0f} days "
        f"({v:.5f}/day, {index.score_for(node_id) * 100:.0f}% of the fastest mover)"
    )


# ---------------------------------------------------------------------------
# Cohort-relative velocity.
#
# DESIGN NOTE (built in response to a measured weakness, not anticipated):
#
# Raw velocity separated a planted escalation from uniform background churn at
# 2.10x. Under BURSTY churn (reorgs, project elevations, onboarding waves) that
# fell to 1.69x, because a reorg moves thirty people into a privileged group on
# the same day and each of them shows exactly the velocity signature an
# escalation shows.
#
# The fix cannot be a higher threshold on magnitude, because bursts routinely
# move people FURTHER than a single escalation does. It has to exploit the one
# structural difference between the two:
#
#     A reorg moves a COHORT along the SAME path at the SAME time.
#     An attacker's escalation moves ONE identity, alone.
#
# So velocity is divided by the size of the cohort that moved the same way in
# the same interval. Thirty people gaining Finance-Admins together is thirty
# identities each with cohort size 30, and their adjusted velocity drops by a
# factor of thirty. One identity gaining Domain-Admins alone has cohort size 1
# and keeps its full score.
#
# HONEST LIMITATION, AND IT IS A REAL ATTACK
#
# This is straightforwardly evadable. An attacker who escalates as part of a
# genuine reorg, or who escalates several identities together to look like one,
# gets the cohort discount applied in their favour. The adjustment raises the
# cost of the attack rather than closing it, and it should be described that way
# rather than as a detection.
# ---------------------------------------------------------------------------


def build_cohort_velocity_index(
    timeline: GraphTimeline,
    scorer: CriticalityScorer,
    threshold: float = 0.5,
) -> VelocityIndex:
    """Velocity discounted by how many identities moved the same way together."""
    base = build_velocity_index(timeline, scorer, threshold)
    snaps = list(timeline)
    if len(snaps) < 2 or not base.velocity:
        return base

    first, last = snaps[0], snaps[-1]

    # For each node, which outgoing targets are NEW in the final snapshot.
    gained: dict[str, frozenset[str]] = {}
    for node_id in base.velocity:
        if not last.has_node(node_id):
            continue
        before = (
            {d for d, _ in first.out_edges(node_id)} if first.has_node(node_id) else set()
        )
        after = {d for d, _ in last.out_edges(node_id)}
        new = after - before
        if new:
            gained[node_id] = frozenset(new)

    # Cohort size: how many identities gained this same target.
    target_counts: dict[str, int] = {}
    for targets in gained.values():
        for t in targets:
            target_counts[t] = target_counts.get(t, 0) + 1

    adjusted = VelocityIndex(days=base.days)
    for node_id, v in base.velocity.items():
        targets = gained.get(node_id)
        # Largest cohort the identity moved with. Using the max rather than the
        # min is deliberate: an identity that moved with a crowd along ANY path
        # is most likely part of that crowd.
        cohort = max((target_counts[t] for t in targets), default=1) if targets else 1
        adjusted.velocity[node_id] = v / cohort
        adjusted.delta[node_id] = base.delta.get(node_id, 0.0)

    peak = max(adjusted.velocity.values(), default=0.0)
    if peak > 0:
        adjusted.normalised = {k: v / peak for k, v in adjusted.velocity.items()}
    return adjusted
