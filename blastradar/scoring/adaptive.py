"""
Dispersion-gated adaptive blast weighting.

DESIGN NOTE (this component exists because of a specific measured failure):

Scenario S3 (`saturated-tier0`) is a real intrusion at Tier-0 surrounded by many
benign Tier-0 alerts. BlastRadar scored nDCG 0.500 there against severity+IOC's
1.000. The diagnosis is straightforward once stated: when every alert in
contention is equally close to the crown jewels, the blast-radius term takes
nearly the same value for all of them. It cannot separate anything, but it still
consumes 35% of the score's weight, which means it is actively diluting the two
signals (severity and threat intel) that CAN separate them.

The general principle, which is worth stating in the language of the problem
rather than the language of the fix:

    A ranking signal with no spread across the candidate set carries no
    information about that set, and weight spent on it is weight taken away
    from signals that do.

So the blast weight is gated on the DISPERSION of blast scores across the alert
batch actually being ranked. High spread means proximity is discriminating and
gets full weight. Low spread means everything is equidistant, so the term is
attenuated toward zero and the fused score falls back to severity and threat
intel, which is exactly the correct behaviour in that regime.

WHY COEFFICIENT OF VARIATION

Dispersion is measured as std/mean rather than raw standard deviation because
the blast score is on an absolute [0, 1] scale whose typical magnitude varies
with the crown-jewel set. A raw standard deviation of 0.05 means something very
different when the mean is 0.9 than when it is 0.06. CV is scale-free, which is
what makes a single threshold work across organisations of different shapes.

WHAT THIS IS NOT

This is not a learned or adaptive-in-time mechanism, and calling it "adaptive"
should not be allowed to imply more than it does. It is a per-batch statistic
computed from the current candidate set, with two constants. It has no memory
and it does not improve with use.

HONEST RISK

Gating on a statistic of the candidate set means the score for a given alert is
no longer independent of which other alerts it is ranked alongside. That is
defensible for a ranking system, where only relative order matters, and it would
be indefensible if these scores were ever presented as absolute risk. They must
not be.
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass

from ..alerts.schema import Alert
from ..graph.model import GraphSnapshot
from .blast import BlastRadiusIndex
from .fusion import DEFAULT_WEIGHTS, ScoredAlert, Weights, rank_alerts

# ---------------------------------------------------------------------------
# CALIBRATION, AND AN HONEST NOTE ABOUT IT
#
# These thresholds were originally guessed a priori (0.05 and 0.50) and were
# badly wrong. `run_reachability_sweep.py` measured the actual relationship
# between blast-score CV and ranking quality on a controlled sweep:
#
#     CV 1.98 -> nDCG 0.963      CV 1.06 -> nDCG 0.434
#     CV 1.70 -> nDCG 0.765      CV 0.65 -> nDCG 0.167
#     CV 1.38 -> nDCG 0.579      CV 0.32 -> nDCG 0.063
#
# Pearson r between CV and nDCG is +0.996, which is why gating on CV is the
# right move. But the useful range is roughly 0.6 to 2.0, not 0.05 to 0.50, so
# the original constants would have left the gate wide open across the entire
# region where the signal is worthless.
#
# THESE VALUES ARE THEREFORE FITTED, on the sweep. That is a real caveat and it
# is stated here rather than buried: the sweep is the training set. The five
# scenarios in eval/scenarios.py were NOT used to choose them, so they serve as
# held-out evaluation. Any reported improvement on those scenarios is an
# out-of-sample result; any improvement on the sweep itself would not be.
#
# They are also fitted on ONE topology. Recalibration on a second organisation
# is outstanding work, and until it is done these should be treated as
# order-of-magnitude guidance rather than universal constants.
# ---------------------------------------------------------------------------

#: CV at or below which the blast term is uninformative and fully suppressed.
CV_FLOOR = 0.90

#: CV at or above which the blast term earns full weight.
CV_CEILING = 1.80


@dataclass(frozen=True, slots=True)
class Dispersion:
    cv: float
    mean: float
    stdev: float
    gate: float

    def describe(self) -> str:
        return (
            f"blast CV={self.cv:.3f} (mean={self.mean:.3f}, sd={self.stdev:.3f}) "
            f"-> blast weight x{self.gate:.2f}"
        )


def measure_dispersion(
    alerts: list[Alert], index: BlastRadiusIndex
) -> Dispersion:
    scores = [index.score_for(a.entity_id) for a in alerts]
    if len(scores) < 2:
        return Dispersion(cv=0.0, mean=0.0, stdev=0.0, gate=0.0)

    mean = statistics.mean(scores)
    stdev = statistics.pstdev(scores)
    if mean <= 1e-9:
        # Every alert is unreachable from any jewel. The term is meaningless.
        return Dispersion(cv=0.0, mean=mean, stdev=stdev, gate=0.0)

    cv = stdev / mean
    if cv <= CV_FLOOR:
        gate = 0.0
    elif cv >= CV_CEILING:
        gate = 1.0
    else:
        gate = (cv - CV_FLOOR) / (CV_CEILING - CV_FLOOR)
    return Dispersion(cv=cv, mean=mean, stdev=stdev, gate=gate)


# ---------------------------------------------------------------------------
# HEAD-TIE GATE (review item 3, run_tie_gate.py)
#
# E6 (pre-registered, fresh seeds) found the share of principals tied at the top
# blast score predicts ranking quality better than CV (pooled r -0.898 vs
# +0.832), and unlike CV it also tracks the far left limb, where many zero
# scores inflate CV. The batch version used here: the share of alerts in the
# batch whose entity ties the batch's maximum blast score. Many ties at the top
# means the term cannot separate the head of the queue, so it is attenuated.
#
# Thresholds are calibrated by run_tie_gate.py on the same tiered sweep, at the
# same quality levels the CV thresholds sit at; S1-S5 stay held out.
# ---------------------------------------------------------------------------

# RESULT (pre-registered, 1,000 held-out runs): NOT ADOPTED. Tie gate 0.312 vs
# CV gate 0.341 mean nDCG; S5 0.331 vs 0.461. Head-tie share predicts how useful
# the graph is across an ORG (E6), but as a per-BATCH gate it misses S5, where
# the decoys are distinct (low tie) yet misleading. CV stays the default; this
# is kept as an option with its calibrated thresholds so the result reproduces.

#: Head-tie share at or below which the blast term earns full weight (calibrated).
TIE_LO = 0.0869
#: Head-tie share at or above which the blast term is fully suppressed (calibrated).
TIE_HI = 0.4803


def measure_head_tie(alerts: list[Alert], index: BlastRadiusIndex) -> float:
    scores = [index.score_for(a.entity_id) for a in alerts]
    if not scores:
        return 1.0
    top = max(scores)
    if top <= 1e-9:
        return 1.0
    return sum(1 for x in scores if abs(x - top) < 1e-9) / len(scores)


def tie_gate(tie: float, lo: float | None = None, hi: float | None = None) -> float:
    lo = TIE_LO if lo is None else lo
    hi = TIE_HI if hi is None else hi
    if tie <= lo:
        return 1.0
    if tie >= hi:
        return 0.0
    return (hi - tie) / (hi - lo)


def rank_alerts_adaptive(
    alerts: list[Alert],
    snapshot: GraphSnapshot,
    index: BlastRadiusIndex,
    weights: Weights = DEFAULT_WEIGHTS,
    statistic: str = "cv",
) -> tuple[list[ScoredAlert], Dispersion]:
    """Rank with the blast term gated on its own informativeness.

    Returns the ranking and the dispersion measurement, so the gate is
    reportable rather than a hidden adjustment. An explanation layer that
    silently changed the weights would violate the project's whole premise.
    """
    disp = measure_dispersion(alerts, index)
    if statistic == "tie":
        disp = Dispersion(cv=disp.cv, mean=disp.mean, stdev=disp.stdev,
                          gate=tie_gate(measure_head_tie(alerts, index)))
    elif statistic != "cv":
        raise ValueError(f"unknown gate statistic {statistic!r}")

    gated = Weights(
        severity=weights.severity,
        blast_radius=weights.blast_radius * disp.gate,
        ioc_confidence=weights.ioc_confidence,
        # The choke-point term is gated too: it is derived from the same graph
        # structure and is equally uninformative when everything is equidistant.
        choke_point_bonus=weights.choke_point_bonus * disp.gate,
    )
    # Degenerate case: if the gate zeroes the blast term entirely, the remaining
    # weights still normalise, so this cleanly becomes the severity+IOC baseline.
    return rank_alerts(alerts, snapshot, index, gated), disp
