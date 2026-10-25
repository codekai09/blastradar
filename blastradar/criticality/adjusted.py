"""
Exclusivity-adjusted criticality.

DESIGN NOTE (this component exists because of a measured result, not a hunch):

Two anomalies during Track 1 and Track 2 evaluation pointed the same direction:
dropping crown-jewel labels improved ranking quality, and inferred criticality
(3 jewels) outperformed labelled criticality (6 jewels) end-to-end.

`verify_mechanism.py` establishes the cause. It is not label quantity. Blast
radius loses discriminative power when a crown jewel is BROADLY REACHABLE: if a
fifth of the organisation can reach an asset, a fifth of the organisation gets a
high blast score, the distribution flattens, and the term stops separating
anything while still injecting noise.

Evidence:
  - Pearson r = -0.952 between a jewel set's maximum reachability and the mean
    nDCG@10 it produces, over 60 random subsets.
  - Removing the single broadly-reachable jewel (source code repo, reachable by
    19.1% of principals) from the labelled set gains +0.168 nDCG, which is
    exactly the labelled-versus-inferred gap. One asset accounted for all of it.

THE ADJUSTMENT

    adjusted_criticality = declared_criticality x (1 - reach_fraction)

CONCEPTUAL CONSEQUENCE, WHICH SHOULD BE STATED RATHER THAN GLOSSED

This changes what blast radius means. It is no longer "proximity to something
valuable"; it is "proximity to something valuable that is not already broadly
exposed". Those are different quantities, and the second is the one that carries
information for TRIAGE.

That is defensible but it is a genuine narrowing of the claim, and it has an
operational corollary worth saying out loud: an asset that half the organisation
can already reach is a governance problem, not a triage signal. Blast-radius
ranking cannot help you with it, and pretending otherwise by leaving it weighted
at 1.0 actively degrades the queue. The right response to a broadly-reachable
crown jewel is to go reduce its reachability, not to rank alerts about it.

LIMITATION

The adjustment recovers +0.102 of the +0.168 available from outright removal, so
the linear form is a partial fix. A steeper penalty (quadratic, or a hard cutoff
above some reachability threshold) may recover more, but the linear form was
chosen because it is monotone, has no free parameter to tune, and therefore
cannot be accused of being fitted to this dataset. Testing steeper forms on a
second synthetic org is future work.
"""

from __future__ import annotations

from ..graph.model import GraphSnapshot
from ..graph.reach import reach_fractions
from .base import CriticalityScorer

#: Floor on the discount multiplier.
#:
#: Without this, a jewel reachable by 100% of principals discounts to exactly
#: 0.0, which drops it from the jewel set entirely. On the `flat` archetype that
#: annihilated EVERY jewel, producing an empty index and all-zero blast scores,
#: and the replication harness then reported "exclusivity fix NOT HELD" from a
#: pipeline where the graph term was absent rather than unhelpful. A universally
#: reachable crown jewel should carry little weight; it should not silently
#: delete itself and take the rest of the scoring with it.
MIN_MULTIPLIER = 0.05


class ExclusivityAdjusted:
    """Wraps any CriticalityScorer, discounting broadly-reachable assets.

    Composes rather than replaces, so it applies equally to labelled and
    inferred criticality. That composability is the reason `CriticalityScorer`
    was made a protocol rather than a base class.
    """

    def __init__(self, inner: CriticalityScorer, exponent: float = 1.0) -> None:
        self.inner = inner
        #: 1.0 is the linear, parameter-free form. Raising it steepens the
        #: penalty; anything other than 1.0 should be reported as a tuned value.
        self.exponent = exponent
        self.name = f"{inner.name}+exclusivity"
        self.reach: dict[str, float] = {}

    def score(self, snapshot: GraphSnapshot) -> dict[str, float]:
        base = self.inner.score(snapshot)
        if not base:
            return {}
        self.reach = reach_fractions(snapshot, set(base))
        adjusted = {
            node_id: crit
            * max(
                MIN_MULTIPLIER,
                (1.0 - self.reach.get(node_id, 0.0)) ** self.exponent,
            )
            for node_id, crit in base.items()
        }

        # RENORMALISE so the top-ranked jewel keeps its original criticality.
        #
        # Without this, the discount is absolute, and callers threshold on the
        # adjusted value. That conflates two different questions: "is this asset
        # a crown jewel?" (a business fact) and "how much does its exposure
        # dilute its usefulness for triage?" (a graph property). On the flat
        # archetype every jewel was reachable by 100% of principals, every
        # adjusted value fell below the threshold, and the entire jewel set
        # vanished -- turning a weighting adjustment into a silent deletion.
        #
        # The adjustment is about RELATIVE exclusivity. Rescaling to preserve
        # the maximum keeps the ordering and the ratios between jewels, which is
        # all the blast-radius seed actually uses, while leaving set membership
        # to the underlying scorer where it belongs.
        peak_base = max(base.values(), default=0.0)
        peak_adj = max(adjusted.values(), default=0.0)
        if peak_adj <= 0.0:
            return dict(base)
        scale = peak_base / peak_adj
        return {k: min(1.0, v * scale) for k, v in adjusted.items()}

    def explain(self, node_id: str) -> str:
        r = self.reach.get(node_id)
        if r is None:
            return "not scored"
        return f"reachable by {r * 100:.1f}% of principals, discounted by x{1 - r:.3f}"
