"""
Ranking metrics.

DESIGN NOTE (the original project plan specified the wrong metric):

The submitted abstract says the system will be "validated against a benchmark
alert dataset for precision/recall". Precision and recall are CLASSIFICATION
metrics. They answer "of the things you flagged, how many were right?" and
they are order-insensitive: a ranking that puts the true positive 1st and one
that puts it 400th have identical precision and recall.

But BlastRadar does not classify anything. It never says "this is malicious".
It reorders a queue. So the metric has to be order-sensitive, or it cannot
measure the thing the system actually does.

What is used instead:

  nDCG@k    Standard IR measure of ranking quality with position discounting.
            The right general-purpose answer.
  P@k       Fraction of the top k that are genuinely part of an attack. Maps
            directly to "if an analyst only gets through 10 alerts this shift,
            how many mattered?"
  MRR       Reciprocal rank of the first true positive.
  ATTFP     Analyst Time To First True Positive: the rank position of the first
            genuine alert. The most operationally honest number in this file,
            because it corresponds to actual wasted analyst effort, and it is
            the number a SOC lead would care about.

ATTFP is the headline. nDCG is the one reviewers will expect.
"""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RankingResult:
    #: nDCG at the k passed to evaluate_ranking (default 10). Named `ndcg`
    #: rather than `ndcg_at_10` because it was NOT always at 10, and a field
    #: name that lies about its own contents is a bug waiting to be quoted in a
    #: report.
    ndcg: float
    k: int
    precision_at_5: float
    precision_at_10: float
    mrr: float
    attfp: int | None  # None when the queue contains no true positive at all
    n_alerts: int
    n_relevant: int

    def summary(self) -> str:
        attfp = "n/a" if self.attfp is None else str(self.attfp)
        return (
            f"nDCG@{self.k}={self.ndcg:.3f}  P@5={self.precision_at_5:.3f}  "
            f"P@10={self.precision_at_10:.3f}  MRR={self.mrr:.3f}  ATTFP={attfp}"
        )


def _dcg(relevances: list[float], k: int) -> float:
    return sum(
        rel / math.log2(i + 2) for i, rel in enumerate(relevances[:k])
    )


def evaluate_ranking(
    ranked_ids: list[str], relevance: dict[str, float], k: int = 10
) -> RankingResult:
    """Score a ranking against graded ground truth.

    `relevance` maps alert_id -> graded relevance (0 = noise, 1 = part of the
    attack chain, 2 = the pivotal step). Graded rather than binary because not
    every alert in a chain matters equally, and nDCG can use the gradation.
    """
    rels = [relevance.get(aid, 0.0) for aid in ranked_ids]
    ideal = sorted(relevance.values(), reverse=True)

    idcg = _dcg(ideal, k)
    ndcg = (_dcg(rels, k) / idcg) if idcg > 0 else 0.0

    def p_at(n: int) -> float:
        # Denominator is n, not min(n, len(rels)). Standard P@k charges you for
        # a short queue: retrieving 1 relevant item in a 3-alert queue is
        # P@5 = 0.2, not 0.333. The previous form silently inflated the score
        # whenever the queue was shorter than k.
        if n <= 0:
            return 0.0
        return sum(1 for r in rels[:n] if r > 0) / n

    first = next((i + 1 for i, r in enumerate(rels) if r > 0), None)

    return RankingResult(
        ndcg=ndcg,
        k=k,
        precision_at_5=p_at(5),
        precision_at_10=p_at(10),
        mrr=(1.0 / first) if first else 0.0,
        attfp=first,
        n_alerts=len(ranked_ids),
        n_relevant=sum(1 for v in relevance.values() if v > 0),
    )


def compare(
    baseline: RankingResult, treatment: RankingResult
) -> dict[str, float | None]:
    """Deltas, treatment minus baseline. Negative means BlastRadar did worse.

    Reported unfiltered. Suppressing the cases where the treatment loses would
    make the whole evaluation worthless, and those cases are the most
    informative thing the harness produces.
    """
    attfp_delta: float | None = None
    if baseline.attfp is not None and treatment.attfp is not None:
        # Negative is GOOD here: the analyst reached a real alert sooner.
        attfp_delta = float(treatment.attfp - baseline.attfp)

    return {
        "ndcg": treatment.ndcg - baseline.ndcg,
        "precision_at_5": treatment.precision_at_5 - baseline.precision_at_5,
        "precision_at_10": treatment.precision_at_10 - baseline.precision_at_10,
        "mrr": treatment.mrr - baseline.mrr,
        "attfp_delta": attfp_delta,
    }
