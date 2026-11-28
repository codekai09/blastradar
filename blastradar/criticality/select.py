"""
Turning inferred criticality scores into a crown-jewel set.

DESIGN NOTE (O4 in HANDOFF.md; why this module exists):

`InferredCriticality.score` rescales so the strongest node is always 1.0. A
fixed cutoff on that rescaled value (Track 2 used 0.6) is therefore RELATIVE to
the best node in the estate. That is fine when some asset is visibly guarded.
It fails when none is: on the siloed archetype no node carries any protection
signal, the best node is mediocre, it rescales to 1.0 anyway, and 200+ ordinary
shares and workstations clear 0.6. A jewel set that large destroys blast-score
dispersion (F1), which is exactly the condition under which the graph term
stops helping.

A relative rule cannot say "nothing here looks critical". The rules below can:

  relative(th)      current behaviour, kept for comparison
  absolute(a)       raw (pre-rescale) score must reach `a`
  capped(a, k)      absolute(a), then at most k nodes; if a tie straddles the
                    k-th place, the whole tied group is dropped rather than
                    admitted, because picking among identical scores by node
                    ID would be an arbitrary choice presented as inference

An EMPTY result is a legitimate answer, and callers must report it as such
("no criticality evidence; blast term disabled") rather than score against it
silently.
"""

from __future__ import annotations

from .inferred import InferredCriticality


def relative(scorer: InferredCriticality, scores: dict[str, float], th: float) -> dict[str, float]:
    return {k: v for k, v in scores.items() if v >= th}


def absolute(scorer: InferredCriticality, scores: dict[str, float], a: float) -> dict[str, float]:
    return {k: scores[k] for k, r in scorer.raw.items() if r >= a and k in scores}


def capped(
    scorer: InferredCriticality, scores: dict[str, float], a: float, k: int
) -> dict[str, float]:
    passing = absolute(scorer, scores, a)
    if len(passing) <= k:
        return passing
    ordered = sorted(passing, key=lambda n: (-scorer.raw[n], n))
    boundary = scorer.raw[ordered[k - 1]]
    keep = [n for n in ordered[:k] if scorer.raw[n] > boundary + 1e-12]
    # If the k-th node ties with the (k+1)-th, the tied group is excluded.
    if scorer.raw[ordered[k]] < boundary - 1e-12:
        keep = ordered[:k]
    return {n: passing[n] for n in keep}


#: Adopted 2026-11-28 by run_jewel_selection.py under a pre-registered rule
#: (held-out gain >= +0.02 and S1-S5 not worse by > 0.02). Result: +0.0204
#: held-out, S1-S5 unchanged. MARGINAL: it clears the bar by 0.0004. The
#: clear win is set-size sanity (flat 181 -> 1, siloed 143 -> 20 nodes), not
#: ranking quality. Siloed stays poor (0.118 vs 0.548 labelled) for a reason
#: no selection rule can fix: with no controls deployed there, ordinary silo
#: shares are structurally identical to the real jewels.
DEFAULT_ABSOLUTE = 0.45


def default_jewels(scorer: InferredCriticality, scores: dict[str, float]) -> dict[str, float]:
    return absolute(scorer, scores, DEFAULT_ABSOLUTE)
