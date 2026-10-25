"""
Asset criticality as a pluggable component.

DESIGN NOTE (this is the Track 2 seam, and the project's biggest hidden risk):

Blast radius is defined as proximity to something critical. Which means the
entire scoring function is a function of a criticality assignment. Phase 1
took that assignment as a given: a human labels the Tier-0 assets, and we
measure distance to them.

That assumption is where the project is most vulnerable to a sharp reviewer,
for two reasons.

  1. OPERATIONAL. Real organisations do not have an accurate, current
     crown-jewel inventory. That absence is precisely the problem everyone
     has. A tool that requires one as input has assumed away the hard part.

  2. METHODOLOGICAL. If we hand-label Tier-0 in a synthetic tenant, then
     generate attack scenarios that target Tier-0, then score by distance to
     Tier-0, we have built a circular experiment. It will produce excellent
     numbers that mean nothing.

Making this an interface rather than a field access means Track 2 (inferring
criticality from structure and telemetry) is a drop-in replacement, and means
we can report results under BOTH assignments. The delta between "scored with
perfect human labels" and "scored with inferred labels" is itself a result
worth publishing: it quantifies how much the approach depends on an inventory
nobody actually has.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from ..graph.model import GraphSnapshot


@runtime_checkable
class CriticalityScorer(Protocol):
    """Assigns a business-criticality weight in [0, 1] to graph nodes.

    A weight of 0 means the node is not a target worth protecting; 1.0 means
    it is a crown jewel. Only nodes with weight > 0 act as blast-radius
    targets, so the scorer implicitly defines the crown-jewel set.
    """

    #: Short identifier used when reporting which scorer produced a result.
    name: str

    def score(self, snapshot: GraphSnapshot) -> dict[str, float]:
        """Return {node_id: criticality} for all nodes with criticality > 0."""
        ...


def crown_jewels(
    scorer: CriticalityScorer, snapshot: GraphSnapshot, threshold: float = 0.5
) -> dict[str, float]:
    """Nodes the scorer considers worth protecting, above a threshold.

    The threshold is a reported parameter, not a hidden constant: moving it
    changes how many targets the blast-radius calculation pulls toward, and
    the sensitivity analysis sweeps it.
    """
    return {k: v for k, v in scorer.score(snapshot).items() if v >= threshold}
