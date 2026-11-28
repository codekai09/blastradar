"""
Weight sensitivity analysis.

DESIGN NOTE (this is the answer to the single most dangerous interview question):

"Why 0.35?"

There is no good verbal answer to that question. Any attempt to justify a
specific constant by argument is post-hoc rationalisation, and an experienced
interviewer will recognise it as such immediately.

The good answer is to stop defending the number and measure its influence
instead. This module samples weight vectors uniformly from the simplex
(Dirichlet(1,1,1), which is the uniform distribution over valid weightings),
re-ranks under each, and measures how far the ranking moves from the default
using Kendall's tau.

Two possible outcomes, both of which are answers:

  HIGH STABILITY (tau stays near 1.0). The specific weights barely matter.
  The ranking is driven by the components, not their weighting, so "why 0.35"
  is not an interesting question and you can say so with evidence.

  LOW STABILITY (tau spreads widely). The weights are load-bearing, the
  default is arbitrary, and the honest conclusion is that they must be learned
  from analyst feedback or elicited from a SOC lead rather than assumed. That
  is a limitation to report, and it is also the strongest possible motivation
  for the feedback-loop component.

Reporting whichever one is true is what makes this defensible. Deciding in
advance which one you want is what makes it worthless.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from ..alerts.schema import Alert
from ..graph.model import GraphSnapshot
from ..scoring.blast import BlastRadiusIndex
from ..scoring.fusion import DEFAULT_WEIGHTS, Weights, rank_alerts


def kendall_tau(a: list[str], b: list[str]) -> float:
    """Kendall's tau-a between two orderings of the same items.

    Implemented directly rather than pulled from scipy so the computation is
    visible and explicable. O(n^2), which is fine at evaluation scale and would
    need replacing with the merge-sort variant if it ever ran on full queues.
    """
    pos_b = {item: i for i, item in enumerate(b)}
    order = [pos_b[item] for item in a if item in pos_b]
    n = len(order)
    if n < 2:
        return 1.0
    concordant = discordant = 0
    for i in range(n):
        for j in range(i + 1, n):
            if order[i] < order[j]:
                concordant += 1
            elif order[i] > order[j]:
                discordant += 1
    total = concordant + discordant
    return (concordant - discordant) / total if total else 1.0


@dataclass(frozen=True, slots=True)
class SensitivityResult:
    n_samples: int
    mean_tau: float
    min_tau: float
    p05_tau: float
    #: Mean absolute change in the rank position of the top-ranked alert.
    mean_top1_shift: float
    #: Fraction of sampled weightings that preserved the default's top alert.
    top1_agreement: float

    def summary(self) -> str:
        return (
            f"n={self.n_samples}  mean tau={self.mean_tau:.3f}  "
            f"5th pct={self.p05_tau:.3f}  min={self.min_tau:.3f}  "
            f"top-1 agreement={self.top1_agreement * 100:.0f}%"
        )

    def verdict(self) -> str:
        if self.p05_tau >= 0.9 and self.top1_agreement >= 0.8:
            return (
                "STABLE. The ranking is driven by the components rather than their "
                "weighting, so the specific default constants are not load-bearing. "
                "Report the weights as a prior with demonstrated low influence."
            )
        if self.top1_agreement >= 0.8:
            # Kept separate from the tau verdict on purpose. Analysts work the
            # head of the queue, so head stability and deep-order stability are
            # different claims, and collapsing them into one word either hides
            # the instability or hides the stability.
            return (
                f"HEAD STABLE, DEEP ORDER UNSTABLE. The top alert survives "
                f"{self.top1_agreement * 100:.0f}% of reweightings, but deep ordering "
                f"moves (5th pct tau {self.p05_tau:.3f}). The default weights are a "
                "prior: they barely change what an analyst sees first, and they do "
                "change everything below it. Report both numbers, never one."
            )
        if self.p05_tau >= 0.7:
            return (
                "MODERATELY STABLE. Ordering is broadly preserved but the top of the "
                "queue moves under reweighting. Worth eliciting weights from an analyst "
                "rather than assuming them."
            )
        return (
            "UNSTABLE. The weights are load-bearing and the defaults are arbitrary. "
            "This is a genuine limitation: weights must be learned from analyst "
            "close-decisions or elicited, and results under the default weighting "
            "should be reported as one point in a wide distribution, not as the answer."
        )


def run_sensitivity(
    alerts: list[Alert],
    snapshot: GraphSnapshot,
    index: BlastRadiusIndex,
    n_samples: int = 400,
    seed: int = 42,
) -> SensitivityResult:
    # Guard against fabricating a verdict from nothing: kendall_tau returns 1.0
    # for fewer than two items, so an empty queue previously reported
    # "mean tau=1.000, MODERATELY STABLE" with total confidence.
    if len(alerts) < 2:
        raise ValueError(
            f"sensitivity analysis needs at least 2 alerts to rank, got {len(alerts)}"
        )
    if n_samples < 1:
        raise ValueError(f"n_samples must be >= 1, got {n_samples}")

    rng = random.Random(seed)

    reference = [s.alert_id for s in rank_alerts(alerts, snapshot, index, DEFAULT_WEIGHTS)]
    ref_top1 = reference[0] if reference else None
    ref_pos = {aid: i for i, aid in enumerate(reference)}

    taus: list[float] = []
    shifts: list[float] = []
    agreements = 0

    for _ in range(n_samples):
        # Dirichlet(1,1,1) via normalised exponentials: uniform over the simplex.
        raw = [rng.expovariate(1.0) for _ in range(3)]
        total = sum(raw)
        w = Weights(
            severity=raw[0] / total,
            blast_radius=raw[1] / total,
            ioc_confidence=raw[2] / total,
            choke_point_bonus=rng.uniform(0.0, 0.25),
        )
        ranked = [s.alert_id for s in rank_alerts(alerts, snapshot, index, w)]
        taus.append(kendall_tau(reference, ranked))

        if ref_top1 is not None:
            if ranked and ranked[0] == ref_top1:
                agreements += 1
            new_pos = {aid: i for i, aid in enumerate(ranked)}
            shifts.append(abs(new_pos.get(ref_top1, len(ranked)) - ref_pos.get(ref_top1, 0)))

    taus.sort()
    return SensitivityResult(
        n_samples=n_samples,
        mean_tau=sum(taus) / len(taus),
        min_tau=taus[0],
        p05_tau=taus[max(0, int(0.05 * len(taus)))],
        mean_top1_shift=(sum(shifts) / len(shifts)) if shifts else 0.0,
        top1_agreement=agreements / n_samples,
    )
