"""
Track 2: infer asset criticality from graph structure instead of requiring an
inventory.

DESIGN NOTE (why this exists and what it is actually claiming):

Track 1's score is a function of a crown-jewel labelling. Real organisations do
not have an accurate, current one, which means Track 1's numbers are an upper
bound rather than an estimate of field performance. This module attacks that
assumption directly.

THE CENTRAL IDEA: DEFENSIVE INVESTMENT REVEALS VALUE

The signal most projects reach for is reachability, on the intuition that
important things are well-connected. That intuition is wrong, and inverted: a
public file share is reachable by everyone and worth nothing, while the payments
ledger is reachable by twelve people and worth everything. Raw connectivity
measures popularity, not value.

The signal used here instead is REVEALED PREFERENCE. An organisation's security
controls are a costly signal of what it believes is worth protecting. MFA
requirements, PIM approval workflows, and conditional access policies all impose
real friction on real users, and nobody accepts that friction for an asset they
do not care about. So the placement of controls is an observable proxy for a
criticality judgement that was already made, by people who knew the business,
and then never written into an inventory.

This is the interesting claim of Track 2, and it is falsifiable: if control
placement does not recover the labelled jewel set, the idea is wrong, and the
evaluation will say so.

FIVE SIGNALS, COMBINED

  1. Protection    Controls gating inbound paths. Revealed preference.
  2. Exclusivity   Inverse of the principal population that can reach it.
                   Deliberately inverted relative to the naive intuition.
  3. Terminality   Data-plane sink with no outbound privilege. Targets are
                   things you read, not things that act.
  4. Authority     For principals: how much of the estate this identity
                   commands. A role that controls everything is critical even
                   though it holds no data itself.
  5. Guardedness   Mean privilege level of the principals who can reach it.
                   Assets only admins touch are different from assets everyone
                   touches.

Signals are combined linearly and reported separately, so when inference fails
it is possible to say WHICH signal failed rather than shrugging at a black box.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..graph.model import GraphSnapshot, NodeType
from ..graph.reach import forward_closure, inbound_index, principals, reach_counts

# ---------------------------------------------------------------------------
# SIGNAL WEIGHTS, AND WHAT ABLATION SAID ABOUT THEM
#
# These began as a prior. `run_track2.py` Q3 now ablates each signal across all
# four topologies, reporting the change in recovery F1 when it is removed
# (negative = the signal was helping):
#
#     signal        tiered    flat  siloed  sprawl    mean
#     protection    -0.356  +0.017  -0.019  -0.138  -0.124
#     exclusivity   -0.194  +0.389  +0.638  +0.238  +0.268
#     terminality   +0.000  +0.000  -0.019  -0.153  -0.043
#     authority     +0.000  +0.000  +0.000  +0.000  +0.000
#     guardedness   -0.194  +0.000  +0.134  -0.051  -0.028
#
# (Re-verified against run_track2.py output on 2026-11-28. An earlier copy of
# this table was stale and propagated into the mid-semester deck.)
#
# END-TO-END RANKING tells a different story for two signals; see
# run_exclusivity_e2e.py. Recovery F1 and ranking quality disagree, which is
# exactly why recovery F1 is not the objective.
#
# Three things follow, and only one of them is comfortable.
#
# 1. PROTECTION IS LOAD-BEARING, which is the good news, because it is the
#    signal the whole revealed-preference argument rests on. It is the single
#    largest contributor on tiered (-0.356) and helps on three of four
#    topologies. The claim survives contact with measurement.
#
# 2. AUTHORITY IS INERT. When it held 0.20 of the weight, ablation gave 0.000 on
#    three topologies and 0.001 on the fourth. Set to 0.0 (so today's ablation of
#    it is trivially zero and is reported as "already zero", not as evidence)
#    below; the computation is retained so the result stays reproducible, and
#    because a signal that is inert on four synthetic orgs is not proven inert
#    in general.
#
# 3. EXCLUSIVITY ACTIVELY HURTS RECOVERY. Removing it IMPROVES F1 by +0.268 on
#    average, and by +0.638 on siloed. This is an uncomfortable result about a
#    signal that seemed well argued, and it is NOT acted on here, deliberately:
#    recovery F1 is not the objective. The objective is end-to-end ranking, and
#    a signal can degrade set recovery while improving the ordering that
#    actually reaches an analyst. Rebalancing on recovery alone would be
#    optimising the wrong quantity. Measuring exclusivity's end-to-end
#    contribution is the next experiment, and until it is run this stays as a
#    documented concern rather than a silent tuning change.
# ---------------------------------------------------------------------------

W_PROTECTION = 0.44
W_EXCLUSIVITY = 0.25
W_TERMINALITY = 0.19
#: Ablated to exactly zero on every topology tested. See the note above.
W_AUTHORITY = 0.0
W_GUARDEDNESS = 0.12

#: Cap on principals sampled for reachability. Full computation is O(P x E),
#: which is fine at a few hundred principals and not at fifty thousand. Sampling
#: keeps the estimator unbiased while bounding cost; the sample size is a
#: reported parameter rather than a hidden constant.
REACH_SAMPLE = 400


@dataclass
class InferenceTrace:
    """Per-node signal breakdown, retained so failures are diagnosable."""

    protection: float = 0.0
    exclusivity: float = 0.0
    terminality: float = 0.0
    authority: float = 0.0
    guardedness: float = 0.0
    final: float = 0.0

    def explain(self) -> str:
        return (
            f"protection={self.protection:.2f} exclusivity={self.exclusivity:.2f} "
            f"terminality={self.terminality:.2f} authority={self.authority:.2f} "
            f"guardedness={self.guardedness:.2f} -> {self.final:.2f}"
        )


class InferredCriticality:
    """Structural criticality inference. Requires no analyst labels."""

    name = "inferred"

    def __init__(self, seed: int = 0, reach_sample: int = REACH_SAMPLE) -> None:
        self.seed = seed
        self.reach_sample = reach_sample
        self.traces: dict[str, InferenceTrace] = {}
        self._inbound: dict[str, list] = {}

    # ------------------------------------------------------------------

    def score(self, snapshot: GraphSnapshot) -> dict[str, float]:
        self.traces = {}

        reach_count, reacher_privilege = reach_counts(snapshot)
        authority = self._authority(snapshot)
        n_principals = max(1, len(principals(snapshot)))
        # Built once, in one pass. Previously rebuilt per node by scanning the
        # whole graph, which was O(V x E) and 99.8% of this function's runtime.
        self._inbound = inbound_index(snapshot)

        raw: dict[str, float] = {}
        for node in snapshot.nodes():
            nid = node.node_id
            t = InferenceTrace()

            t.protection = self._protection(snapshot, nid)
            reached_by = reach_count.get(nid, 0)
            # Inverted on purpose: reachable by few means guarded, not obscure.
            t.exclusivity = 1.0 - min(1.0, reached_by / n_principals)
            # An unreachable node is not "maximally exclusive", it is orphaned.
            if reached_by == 0:
                t.exclusivity = 0.0
            t.terminality = self._terminality(snapshot, nid)
            t.authority = authority.get(nid, 0.0)
            t.guardedness = reacher_privilege.get(nid, 0.0)

            t.final = (
                W_PROTECTION * t.protection
                + W_EXCLUSIVITY * t.exclusivity
                + W_TERMINALITY * t.terminality
                + W_AUTHORITY * t.authority
                + W_GUARDEDNESS * t.guardedness
            )
            self.traces[nid] = t
            raw[nid] = t.final

        # Rescale to [0, 1] against the observed maximum. Criticality is
        # inherently relative: "most important thing in this estate" is
        # meaningful, "0.87 absolute criticality" is not.
        peak = max(raw.values(), default=0.0)
        if peak <= 0:
            return {}
        # Raw (pre-rescale) scores are kept because the rescale hides absolute
        # strength: on an estate with no protected assets the best node is
        # mediocre, yet it still rescales to 1.0. See criticality/select.py.
        self.raw = {k: v for k, v in raw.items() if v > 0}
        self.peak = peak
        scaled = {k: v / peak for k, v in raw.items() if v > 0}
        for k in scaled:
            self.traces[k].final = scaled[k]
        return scaled

    # ------------------------------------------------------------------
    # Signals
    # ------------------------------------------------------------------

    def _protection(self, snapshot: GraphSnapshot, node_id: str) -> float:
        """Fraction of inbound edges gated by a costly control."""
        inbound = self._inbound.get(node_id, ())
        if not inbound:
            return 0.0
        gated = sum(
            1
            for a in inbound
            if a.mfa_required or a.approval_required or a.conditional_access
        )
        return gated / len(inbound)

    def _terminality(self, snapshot: GraphSnapshot, node_id: str) -> float:
        """Data sink with no outbound privilege. Targets are read, not actors."""
        node = snapshot.node(node_id)
        out_degree = sum(1 for _ in snapshot.out_edges(node_id))
        if node.node_type != NodeType.RESOURCE:
            return 0.0
        return 1.0 if out_degree == 0 else 1.0 / (1.0 + out_degree)

    def _authority(self, snapshot: GraphSnapshot) -> dict[str, float]:
        """For groups and roles: how much of the estate this identity commands."""
        out: dict[str, float] = {}
        targets = [
            n.node_id for n in snapshot.nodes() if n.node_type == NodeType.RESOURCE
        ]
        n_targets = max(1, len(targets))
        target_set = set(targets)

        for node in snapshot.nodes():
            if node.node_type not in (NodeType.GROUP, NodeType.ROLE):
                continue
            seen = forward_closure(snapshot, node.node_id)
            out[node.node_id] = len(seen & target_set) / n_targets
        return out


@dataclass
class RecoveryResult:
    """How well inference recovered a known jewel set."""

    precision: float
    recall: float
    f1: float
    spearman: float
    n_true: int
    n_predicted: int
    missed: list[str] = field(default_factory=list)
    spurious: list[str] = field(default_factory=list)

    def summary(self) -> str:
        return (
            f"P={self.precision:.3f} R={self.recall:.3f} F1={self.f1:.3f} "
            f"rho={self.spearman:+.3f}  (true={self.n_true}, predicted={self.n_predicted})"
        )


def evaluate_recovery(
    inferred: dict[str, float], truth: dict[str, float], threshold: float = 0.5
) -> RecoveryResult:
    """Compare an inferred jewel set against the labelled ground truth.

    Note this is a CLASSIFICATION comparison, and precision/recall are the right
    metrics here, unlike in the alert-ranking evaluation. The task genuinely is
    "did you identify the right set of assets", which is order-insensitive.
    """
    pred = {k for k, v in inferred.items() if v >= threshold}
    true = set(truth)

    tp = len(pred & true)
    precision = tp / len(pred) if pred else 0.0
    recall = tp / len(true) if true else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return RecoveryResult(
        precision=precision,
        recall=recall,
        f1=f1,
        spearman=_spearman(inferred, truth),
        n_true=len(true),
        n_predicted=len(pred),
        missed=sorted(true - pred),
        spurious=sorted(pred - true),
    )


def _spearman(inferred: dict[str, float], truth: dict[str, float]) -> float:
    """Rank correlation over the union of scored nodes.

    Measures whether inference ORDERS assets correctly even when the absolute
    threshold is off, which is the more forgiving and more useful question:
    blast-radius scoring uses criticality as a continuous weight, not a binary.
    """
    keys = sorted(set(inferred) | set(truth))
    if len(keys) < 2:
        return 0.0
    a = [inferred.get(k, 0.0) for k in keys]
    b = [truth.get(k, 0.0) for k in keys]

    def ranks(xs: list[float]) -> list[float]:
        order = sorted(range(len(xs)), key=lambda i: xs[i])
        out = [0.0] * len(xs)
        i = 0
        while i < len(order):
            j = i
            while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
                j += 1
            avg = (i + j) / 2.0 + 1.0
            for k in range(i, j + 1):
                out[order[k]] = avg
            i = j + 1
        return out

    ra, rb = ranks(a), ranks(b)
    n = len(ra)
    mean_a, mean_b = sum(ra) / n, sum(rb) / n
    num = sum((ra[i] - mean_a) * (rb[i] - mean_b) for i in range(n))
    den_a = sum((ra[i] - mean_a) ** 2 for i in range(n)) ** 0.5
    den_b = sum((rb[i] - mean_b) ** 2 for i in range(n)) ** 0.5
    return num / (den_a * den_b) if den_a and den_b else 0.0
