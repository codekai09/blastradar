"""
Score fusion and explanation.

DESIGN NOTE (read this before an interview, it is the most probed part):

The fused score is a WEIGHTED LINEAR COMBINATION of four bounded components.
That is a deliberate choice over a learned model, and the reasoning matters
more than the formula:

  - Every component is independently inspectable. An analyst can be told
    "this ranked first because blast radius contributed 0.31 of the 0.62"
    and verify it. A gradient-boosted ranker cannot do that, and the SOC/XAI
    literature is consistent that unexplained rankings do not get trusted or
    used.
  - It needs no labelled training data. A learned ranker needs thousands of
    labelled triage decisions, which a student project cannot obtain and which
    most SOCs cannot produce either.
  - It fails predictably. When it is wrong, it is wrong in a way you can trace
    to a specific component, which is what makes the failure analysis in
    eval/scenarios.py possible at all.

THE OBVIOUS OBJECTION, AND THE HONEST ANSWER

"Why 0.35? You made those numbers up."

Yes. They are a prior, not a result. Defending them by argument would be
dishonest, so instead they are treated as a parameter and measured: see
eval/sensitivity.py, which samples the weight simplex and reports how much the
final ranking actually moves (Kendall tau against the default weighting).

If the ranking is stable across a wide region of weight space, the specific
values do not matter much and that is the finding. If it is unstable, the
weights are load-bearing and must be learned or elicited from analysts, and
that is also a finding. Either way the answer to "why 0.35" becomes an
empirical statement rather than a shrug.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..alerts.schema import Alert
from ..graph.model import GraphSnapshot
from .blast import BlastRadiusIndex


@dataclass(frozen=True, slots=True)
class Weights:
    """Fusion weights. The first three should sum to 1.0; the bonus is additive."""

    severity: float = 0.35
    blast_radius: float = 0.35
    ioc_confidence: float = 0.20
    choke_point_bonus: float = 0.10

    def normalised(self) -> "Weights":
        total = self.severity + self.blast_radius + self.ioc_confidence
        if total == 0:
            raise ValueError("fusion weights sum to zero")
        return Weights(
            severity=self.severity / total,
            blast_radius=self.blast_radius / total,
            ioc_confidence=self.ioc_confidence / total,
            choke_point_bonus=self.choke_point_bonus,
        )


DEFAULT_WEIGHTS = Weights()


@dataclass
class ScoredAlert:
    alert: Alert
    score: float
    components: dict[str, float] = field(default_factory=dict)
    explanation: str = ""
    arithmetic: str = ""

    @property
    def alert_id(self) -> str:
        return self.alert.alert_id


def score_alert(
    alert: Alert,
    snapshot: GraphSnapshot,
    index: BlastRadiusIndex,
    weights: Weights = DEFAULT_WEIGHTS,
    inherited: tuple[float, float, str] | None = None,
) -> ScoredAlert:
    """Fuse one alert's components into a single ranked score.

    `inherited` = (blast, choke, entity) taken from the strongest alert in the
    same SIEM incident; used only when it exceeds this alert's own values.
    """
    w = weights.normalised()

    blast = index.score_for(alert.entity_id)
    choke = index.choke_for(alert.entity_id)
    via = None
    if inherited is not None and (inherited[0] > blast or inherited[1] > choke):
        blast, choke = max(blast, inherited[0]), max(choke, inherited[1])
        via = inherited[2]

    contrib_sev = w.severity * alert.severity
    contrib_blast = w.blast_radius * blast
    contrib_ioc = w.ioc_confidence * alert.ioc_confidence
    contrib_choke = w.choke_point_bonus * choke

    total = min(1.0, contrib_sev + contrib_blast + contrib_ioc + contrib_choke)

    components = {
        "severity": alert.severity,
        "blast_radius": blast,
        "ioc_confidence": alert.ioc_confidence,
        "choke_point": choke,
    }

    explanation = _explain(alert, snapshot, index, components)
    if via is not None:
        label = snapshot.node(via).label if snapshot.has_node(via) else via
        explanation += (f"; blast radius INHERITED from {label}, which is in the same "
                        f"SIEM incident ({alert.incident_id})")
    return ScoredAlert(
        alert=alert,
        score=total,
        components=components,
        explanation=explanation,
        arithmetic=_arithmetic(w, components, total),
    )


def entity_coverage(alerts: list[Alert], snapshot: GraphSnapshot) -> tuple[float, list[str]]:
    """Fraction of alerts whose entity actually exists in the graph, plus the misses.

    THIS EXISTS BECAUSE OF A SILENT FAILURE MODE THAT ALREADY BIT US.

    An alert whose `entity_id` is not a node gets blast score 0.0 by dictionary
    default, is scored anyway, and is explained as "has no known path to any
    critical asset" -- wording indistinguishable from a genuinely isolated but
    real entity. Measured: an alert on the nonexistent `usr-9999` scores 0.55 and
    looks entirely plausible.

    This is not hypothetical. Running the hardcoded scenarios against a
    non-tiered archetype scored every true positive at blast 0 and produced a
    full set of confident, meaningless numbers. The failure was invisible until
    someone thought to check.

    Entity resolution is named in alerts/schema.py as the hardest part of a real
    deployment. A system that cannot tell you when the join failed has no
    business reporting a ranking.
    """
    if not alerts:
        return 1.0, []
    missing = sorted({a.entity_id for a in alerts if not snapshot.has_node(a.entity_id)})
    n_missing = sum(1 for a in alerts if not snapshot.has_node(a.entity_id))
    return 1.0 - n_missing / len(alerts), missing


def rank_alerts(
    alerts: list[Alert],
    snapshot: GraphSnapshot,
    index: BlastRadiusIndex,
    weights: Weights = DEFAULT_WEIGHTS,
    strict: bool = False,
    incident_aware: bool = False,
) -> list[ScoredAlert]:
    """Rank alerts. Set `strict=True` to raise rather than silently score
    alerts whose entity is absent from the graph."""
    if strict:
        coverage, missing = entity_coverage(alerts, snapshot)
        if missing:
            raise ValueError(
                f"{len(missing)} alert entities absent from graph "
                f"(coverage {coverage:.1%}): {missing[:5]}"
            )
    # INCIDENT-AWARE MODE (review item 1, run_incident_scoring.py). Initial access
    # usually lands on a low-privilege identity with no graph path to where the
    # attacker ends up, so no graph method can lift it. Only the SIEM's alert
    # correlation links the two. When alerts carry an incident_id, each alert
    # takes the strongest blast and choke values in its incident. Wrong merges
    # by the SIEM raise noise too; that cost is measured, not assumed away.
    # RESULT (pre-registered): NOT OFFERED. At realistic correlation quality the
    # phish rises 38 -> 20 but benign incidents inherit blast too, and mean nDCG
    # falls 0.311 -> 0.286. Kept, off by default, so the negative result is
    # reproducible and a better inheritance rule can be tested against it.
    best: dict[str, tuple[float, float, str]] = {}
    if incident_aware:
        for a in alerts:
            if a.incident_id is None:
                continue
            b, c = index.score_for(a.entity_id), index.choke_for(a.entity_id)
            cur = best.get(a.incident_id)
            if cur is None or (b, c) > (cur[0], cur[1]):
                best[a.incident_id] = (b, c, a.entity_id)
    scored = [score_alert(a, snapshot, index, weights,
                          best.get(a.incident_id) if a.incident_id else None)
              for a in alerts]
    # Tie-break on raw severity then alert id, so ordering is deterministic and
    # reproducible across runs. Non-deterministic ranking would quietly break
    # the evaluation metrics.
    scored.sort(key=lambda s: (-s.score, -s.alert.severity, s.alert_id))
    return scored


def _explain(
    alert: Alert,
    snapshot: GraphSnapshot,
    index: BlastRadiusIndex,
    components: dict[str, float],
) -> str:
    """Plain-language reason, built from the same numbers that produced the score.

    Generated from the actual computation rather than written alongside it, so
    the explanation cannot drift out of sync with the ranking. An explanation
    that can disagree with its own score is worse than no explanation.
    """
    entity = (
        snapshot.node(alert.entity_id).label
        if snapshot.has_node(alert.entity_id)
        else alert.entity_id
    )
    parts: list[str] = []

    if not snapshot.has_node(alert.entity_id):
        return (
            f"UNRESOLVED ENTITY: '{alert.entity_id}' is not present in the identity "
            f"graph, so the blast-radius and choke-point terms are absent from this "
            f"score rather than zero. Treat this ranking as severity plus threat "
            f"intel only."
        )

    nearest = index.nearest_jewel.get(alert.entity_id)
    if nearest is not None:
        jewel_id, path = nearest
        jewel = snapshot.node(jewel_id).label if snapshot.has_node(jewel_id) else jewel_id
        hops = max(0, len(path) - 1)
        if hops == 0:
            parts.append(f"{entity} IS the critical asset {jewel}")
        else:
            steps = []
            for a, b in zip(path, path[1:]):
                try:
                    steps.append(snapshot.edge_attrs(a, b).edge_type.value.lower().replace("_", " "))
                except KeyError:
                    steps.append("reaches")
            parts.append(
                f"{entity} reaches critical asset {jewel} in {hops} step(s) "
                f"via [{' -> '.join(steps)}], attack path cost "
                f"{index.cost_to_jewel.get(alert.entity_id, 0.0):.2f}"
            )
    else:
        parts.append(f"{entity} has no known path to any critical asset")

    if components["choke_point"] > 0.05:
        parts.append(
            f"sits on a choke point crossed by "
            f"{components['choke_point'] * 100:.0f}% of principals' shortest paths to a crown jewel"
        )

    if components["ioc_confidence"] >= 0.7:
        parts.append(f"threat intel confidence {components['ioc_confidence'] * 100:.0f}%")

    return "; ".join(parts)


def _arithmetic(w: Weights, components: dict[str, float], total: float) -> str:
    """Full worked arithmetic for the score.

    Exists so the score can be verified by hand. If you cannot reproduce a
    ranking with a calculator, you cannot defend it in an interview, and an
    analyst cannot audit it in production.
    """
    return (
        f"{w.severity:.3f}*{components['severity']:.3f}(sev) + "
        f"{w.blast_radius:.3f}*{components['blast_radius']:.3f}(blast) + "
        f"{w.ioc_confidence:.3f}*{components['ioc_confidence']:.3f}(ioc) + "
        f"{w.choke_point_bonus:.3f}*{components['choke_point']:.3f}(choke) "
        f"= {total:.4f}"
    )


# ---------------------------------------------------------------------------
# Baselines. Every claim about BlastRadar is a COMPARATIVE claim, so the
# baselines are part of the system, not an afterthought bolted on at eval time.
# ---------------------------------------------------------------------------


def rank_severity_only(alerts: list[Alert]) -> list[ScoredAlert]:
    """The incumbent: rank by severity, break ties arbitrarily but stably.

    This is what a stock SIEM queue does, and it is the thing BlastRadar has to
    beat for the project to mean anything.
    """
    scored = [
        ScoredAlert(alert=a, score=a.severity, components={"severity": a.severity})
        for a in alerts
    ]
    scored.sort(key=lambda s: (-s.score, s.alert_id))
    return scored


def rank_severity_plus_ioc(alerts: list[Alert]) -> list[ScoredAlert]:
    """A stronger baseline: severity fused with threat intel, no graph at all.

    This is the honest baseline. Beating severity-only is easy and proves
    little, because any extra signal helps. The real question is whether the
    GRAPH specifically adds value over simply having better threat intel, so
    this baseline isolates that.
    """
    scored = [
        ScoredAlert(
            alert=a,
            score=0.6 * a.severity + 0.4 * a.ioc_confidence,
            components={"severity": a.severity, "ioc_confidence": a.ioc_confidence},
        )
        for a in alerts
    ]
    scored.sort(key=lambda s: (-s.score, s.alert_id))
    return scored
