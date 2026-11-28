# BlastRadar: instructions for Claude Code

SOC alert re-ranking by attack-path proximity to Tier Zero. Research prototype on
its way to production. Full history and every finding: HANDOFF.md (kept local and
gitignored: it holds personal context; if it is missing, ask for it). Read it before
changing scoring, criticality or evaluation code.

## Commands

- Tests: `PYTHONPATH=. python3 tests/test_core.py` (42 tests, no pytest; must stay green)
- Baseline: `python3 run_evaluation.py`; numbers must match HANDOFF.md section 5
- New scripts need `PYTHONPATH=.`. Each `run_*.py` has a matching `results-*.txt`;
  a change that alters one must say why in the commit message.
- Demo: `PYTHONPATH=. python3 demo.py --bloodhound ad_sampledata.zip`
- Real lab: `run_lab.py`, see LAB.md
- Only runtime dependency: `networkx>=3.0`

## Rules that keep the results defensible

1. **Pre-register.** A new experiment states its prediction and decision rule in
   its docstring before the first run. Never move a threshold after seeing data.
2. **Two baselines, always**: severity-only and severity + threat intel.
3. **Report losses prominently.** Never delete a negative result; mark it
   overturned and keep the script (see HANDOFF section 3).
4. **Never fit on the evaluation set.** Calibrate on the sweep or on named
   calibration seeds; evaluate on held-out seeds and S1-S5.
5. **Rank over ratio.** ATTFP and nDCG, not precision/recall.
6. **Deterministic.** No `hash()` of strings in seeds, no iteration over `set(str)`
   where order matters; outputs must be identical under any PYTHONHASHSEED.
7. **Explanations come from the computation** (`scoring/fusion.py::_explain`), never
   written separately.
8. **Entity resolution refuses to guess.** Ambiguous or unresolved entities are
   reported, never mapped to the nearest match.

## Must not regress

See HANDOFF section 8 (each bug has a test). In short: per-trial RNG seeding,
staleness discount before control surcharges, exclusivity never zeroing the jewel
set, unresolved entities reported not scored, one definition of "principal",
P@k denominator, ESC1 requiring all five conditions, no cross-domain name guesses.

## Defaults that were tested and rejected (do not switch them on casually)

- `rank_alerts(..., incident_aware=True)`: lowers mean nDCG (run_incident_scoring.py)
- `rank_alerts_adaptive(..., statistic="tie")`: worse than CV (run_tie_gate.py)
- Expected-loss fusion: worse than additive (run_review_experiments.py, E3)

## Production priorities (HANDOFF section 7)

Run the lab and the study first. Then: live directory and Entra ID ingestion,
SIEM connectors producing the `blastradar.lab` alert format, incremental graph
refresh with a staleness bound, and the tool's own access control and audit
logging (it is a precomputed attack map next to a live alert feed).
