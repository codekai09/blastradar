"""Track 1 criticality: trust the analyst's labels.

This is the baseline assignment. It represents the optimistic case where an
organisation has a perfect, current crown-jewel inventory. Results under this
scorer are an UPPER BOUND on what the approach achieves, not an estimate of
real-world performance, and should always be reported as such.
"""

from __future__ import annotations

from ..graph.model import GraphSnapshot


class LabeledCriticality:
    """Reads `declared_criticality` straight off the node."""

    name = "labeled"

    def score(self, snapshot: GraphSnapshot) -> dict[str, float]:
        return {
            n.node_id: n.declared_criticality
            for n in snapshot.nodes()
            if n.declared_criticality > 0.0
        }


class NoisyLabeledCriticality:
    """Labels degraded to simulate a realistically imperfect inventory.

    Real inventories are stale and incomplete: assets get decommissioned
    without delisting, new prod databases go untagged for months. This scorer
    drops a fraction of labels entirely and perturbs the rest, so we can
    measure how gracefully the ranking degrades as inventory quality falls.

    That degradation curve is a genuinely publishable result and it costs
    almost nothing to produce, since it reuses the whole existing pipeline.
    """

    name = "labeled-noisy"

    def __init__(
        self, drop_rate: float = 0.3, jitter: float = 0.2, seed: int = 0
    ) -> None:
        self.drop_rate = drop_rate
        self.jitter = jitter
        self.seed = seed

    def score(self, snapshot: GraphSnapshot) -> dict[str, float]:
        import random

        rng = random.Random(self.seed)
        out: dict[str, float] = {}
        for n in snapshot.nodes():
            if n.declared_criticality <= 0.0:
                continue
            if rng.random() < self.drop_rate:
                continue  # asset missing from the inventory entirely
            perturbed = n.declared_criticality + rng.uniform(-self.jitter, self.jitter)
            out[n.node_id] = max(0.0, min(1.0, perturbed))
        return out
