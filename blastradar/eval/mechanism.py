"""
Reusable machinery for testing the reachability/discrimination mechanism on any
topology.

DESIGN NOTE (why the scenarios had to be rewritten to replicate):

The five scenarios in `scenarios.py` hardcode node identifiers (`usr-0007`,
`dev-jump-00`, `grp-server-ops`) that exist only in the tiered generator. Running
them against a flat or siloed org would silently score alerts on entities that do
not exist, producing blast scores of zero and a meaningless comparison. That
failure would be invisible: the numbers would come out, they would just be
measuring nothing.

So replication needs scenarios defined by graph ROLE rather than by name. The
generic scenario below picks its attacker as "the principal with the highest
blast score" and its noise from the general principal population, which is
well-defined in any topology.

This is a deliberately FAVOURABLE scenario design: the true positive is always an
entity that blast radius should be good at surfacing. That is correct for this
specific experiment, because the question is not "is BlastRadar good?" but
"does jewel reachability degrade blast radius's discriminative power?" Using the
case where the mechanism should work best makes the degradation, when it appears,
attributable to reachability rather than to scenario difficulty.
"""

from __future__ import annotations

import random
import statistics

from ..alerts.schema import Alert
from ..graph.model import GraphSnapshot
from ..graph.reach import principals as _principals
from ..graph.reach import reach_fractions as _reach_fractions
from ..scoring.blast import build_index
from ..scoring.fusion import rank_alerts
from .metrics import evaluate_ranking


principals = _principals
reach_fractions = _reach_fractions


def generic_scenario(
    snapshot: GraphSnapshot,
    jewels: dict[str, float],
    n_noise: int = 60,
    seed: int = 0,
) -> tuple[list[Alert], dict[str, float]]:
    """A topology-agnostic favourable scenario.

    The true positive fires on the principal closest to the crown jewels. Noise
    fires on randomly chosen principals at severities that OVERLAP the true
    positive's, so severity alone cannot separate them and the graph term is
    what has to do the work.
    """
    rng = random.Random(seed)
    index = build_index(snapshot, jewels)
    ps = principals(snapshot)
    if not ps:
        return [], {}

    ranked = sorted(ps, key=lambda p: -index.score_for(p))
    attacker = ranked[0]

    alerts = [
        Alert(
            alert_id=f"noise-{i:04d}",
            entity_id=rng.choice(ps),
            title="Suspicious activity",
            severity=round(rng.uniform(0.6, 0.9), 2),
            ioc_confidence=round(rng.uniform(0.0, 0.4), 2),
        )
        for i in range(n_noise)
    ]
    # Severity deliberately mid-range: high enough to be plausible, low enough
    # that severity-only ranking will not find it.
    alerts.append(
        Alert("atk-01", attacker, "Credential misuse", severity=0.70, ioc_confidence=0.45)
    )
    return alerts, {"atk-01": 2.0}


def mean_quality(
    snapshot: GraphSnapshot,
    jewels: dict[str, float],
    trials: int = 12,
    n_noise: int = 60,
) -> tuple[float, float]:
    """Mean nDCG@10 and mean ATTFP over several noise draws.

    Averaging over noise seeds matters: a single draw has enough variance to
    swamp the effect being measured, which is how the original anomaly happened.
    """
    index = build_index(snapshot, jewels)
    ndcgs, attfps = [], []
    for t in range(trials):
        alerts, rel = generic_scenario(snapshot, jewels, n_noise=n_noise, seed=t)
        if not alerts:
            continue
        r = evaluate_ranking(
            [s.alert_id for s in rank_alerts(alerts, snapshot, index)], rel
        )
        ndcgs.append(r.ndcg)
        if r.attfp is not None:
            attfps.append(r.attfp)
    return (
        statistics.mean(ndcgs) if ndcgs else 0.0,
        statistics.mean(attfps) if attfps else 0.0,
    )


def pearson(pairs: list[tuple[float, float]]) -> float:
    if len(pairs) < 3:
        return 0.0
    xs = [p[0] for p in pairs]
    ys = [p[1] for p in pairs]
    mx, my = statistics.mean(xs), statistics.mean(ys)
    num = sum((x - mx) * (y - my) for x, y in pairs)
    den = (sum((x - mx) ** 2 for x in xs) ** 0.5) * (sum((y - my) ** 2 for y in ys) ** 0.5)
    return num / den if den else 0.0


def correlation_test(
    snapshot: GraphSnapshot,
    truth: dict[str, float],
    n_subsets: int = 40,
    seed: int = 4,
) -> tuple[float, list[tuple[float, float]]]:
    """Correlate a jewel subset's maximum reachability against ranking quality.

    Maximum rather than mean reachability: the hypothesis is that ONE broadly
    reachable jewel is sufficient to flatten the distribution, so the max is the
    quantity the mechanism predicts should matter.
    """
    rng = random.Random(seed)
    reach = reach_fractions(snapshot, set(truth))
    candidates = list(truth)
    pairs: list[tuple[float, float]] = []
    for _ in range(n_subsets):
        k = rng.randint(1, len(candidates))
        subset = rng.sample(candidates, k)
        nd, _ = mean_quality(snapshot, {j: truth[j] for j in subset}, trials=6)
        pairs.append((max(reach[j] for j in subset), nd))
    return pearson(pairs), pairs
