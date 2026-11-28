# BlastRadar

Attack-path-aware alert prioritisation for SOC triage. Re-ranks a SIEM alert queue
by each alerted entity's proximity to critical assets through the identity and
privilege graph, fused with detector severity and threat-intel confidence, with a
plain-language explanation attached to every ranking.

**Status: Tracks 1, 2 and 3 implemented and evaluated. Three separate conclusions in
this project were overturned by fixing a measurement rather than by changing the
method; the history is documented rather than tidied away. Working prototype, not
production software.** See Limitations.

---

## The problem

Two alerts land at 2am, both severity "High". One is suspicious PowerShell on an
intern's laptop. The other is the same technique on a service account two hops from
the customer records database. A stock SIEM queue scores them identically, because
severity is computed per-alert, blind to where the alert sits in the organisation's
privilege topology.

BlastRadar reorders that queue by blast radius.

---

## Headline finding, after replication and audit

The dispersion mechanism is the load-bearing result, and it is the third version
of this claim. The first two were wrong.

| version | claim | how it died |
|---|---|---|
| v1 | dropping crown-jewel labels improves ranking | two stacked experimental confounds (`diagnose_degradation.py`) |
| v2 | ranking quality falls monotonically with jewel reachability, r = −0.952 | replication showed both extremes rank badly, so it cannot be monotonic |
| v3 | **ranking quality is driven by DISPERSION of blast scores, r = +0.996** | survives so far |

### The mechanism

> **Ranking quality tracks the coefficient of variation of blast scores across the
> candidate set, at Pearson r = +0.996.** Reachability correlates at −0.943 and was
> only ever a proxy for it.

On the right limb this is the whole story: as reachability rises, every principal
gets close to a jewel, blast scores flatten, CV falls, and the term separates nothing.

**The inverted-U, measured directly** (`run_left_limb.py`, added 2026-11-28). Starting
from the lowest-reachability family (siloed, ~4%) and raising reachability with a leak
group, mean nDCG goes **0.548 → 0.960 (at 5.3% reach) → 0.306**. Both limbs are real.

**But CV does not explain the far left limb.** At the no-leak point CV is at its
*highest* (2.23) while quality is low: many zero scores inflate it. Excluding that
point, CV tracks quality at r = +0.984. The share of principals tied at the top blast
score tracks all nine points (r = −0.930). That is an exploratory observation and a
hypothesis to test, not a finding: separation at the head of the score distribution
may be the real driver, with population CV a good proxy only once most principals
score above zero.

**The sign-flip test is withdrawn.** The mid-semester claim rested on three points
(siloed +1.000, tiered −0.216, sprawl −0.298). Repeated on 105 orgs
(`run_signflip_extended.py`) it is **not confirmed** (Spearman −0.067, p = 0.24). The
instrument is degenerate: when a subset's maximum reachability takes only two values,
"local r" is a fixed two-group contrast, and −0.298 recurs identically across dozens
of unrelated orgs. Two of the original three points were that artefact.

**Transferability.** The dispersion relationship replicates on every topology tested
(r = +0.992, +0.937, +0.996), and the CV at which the term stops paying its way is
stable across the two topologies where it can be measured (1.37 vs 1.53; sprawl never
reaches nDCG 0.5), so the gate's global thresholds are defensible
rather than fitted to one org.

The operational corollary is unchanged: an asset half the organisation can already
reach is a governance problem, not a triage signal.

---

## Results

`python3 run_evaluation.py`. Synthetic org: 458 nodes, 521 edges, seed 1337. Five
scenarios, three deliberately adversarial. Two baselines: severity-only (what a stock
SIEM does) and severity+IOC (isolating whether the graph adds anything beyond better
threat intel).

**2 wins, 3 ties, 0 losses against severity-only.** S1 moves the first true positive
from rank 22 to rank 1. S4 shows +0.000 nDCG while halving ATTFP from 54 to 28,
because the true positive sits outside the top 10 under both rankings, which is why
both metrics are reported.

The honest qualifications:

**Severity+IOC still beats BlastRadar on mean nDCG** (0.481 vs 0.281 labelled). The
graph is not universally additive over better threat intelligence, and reporting only
the severity-only comparison would overstate the result.

**Three of five scenarios are adversarial by construction**, so the mean is a stress
test, not an estimate of field performance.

**Weight sensitivity is mixed.** 400 weightings sampled from the simplex give mean
Kendall tau 0.739, which reads as unstable, but top-1 agreement is 86%. Deep ordering
is sensitive to the weights; the head of the queue is not. Since analysts work the
head, the arbitrary constants matter less than the raw tau suggests.

---

## Robustness and pre-production review (2026-11-28)

Every claim above was re-tested on 10 org seeds × 20 noise draws (1,000 runs),
each test with its decision rule written into the script before it ran.

| Test | Result | Verdict |
|---|---|---|
| "No losses vs severity-only" | S5 loses in 155/200 runs (−0.112 nDCG) | **Overturned**; the original tie was one lucky draw |
| S1 win | 196/200 runs, +0.533 [95% CI +0.501, +0.565] | Holds |
| Severity + intel vs BlastRadar | 0.483 vs 0.311 mean nDCG | Intel still wins on average |
| Queue size (S1) | First real alert at 3,000 alerts: severity #1,094, sev+intel #83, BlastRadar #1.6 | Strongest result; S1's attacker has higher intel than any noise |
| Initial-access phish (S1) | Rank ~38 under BlastRadar; never top 10 | Blind spot for every ranker |
| Incident-aware scoring | Phish 38 → 20 at realistic correlation, but mean nDCG 0.311 → 0.286 | **Not offered** (`run_incident_scoring.py`) |
| Expected-loss fusion (L × I) | 0.297 vs 0.311 | Not adopted |
| Head-tie share as gate | 0.312 vs CV gate 0.341 (CV gate held-out gain +0.030) | CV kept (`run_tie_gate.py`) |
| Head-tie share as predictor | r −0.898 vs CV +0.832, fresh seeds | Confirmed |
| Edge costs ±50%, decay ±50% | top-1 agreement 95% / 96% | Not load-bearing for the head |
| Graph 7/30/90 days stale | Kendall tau 0.993 / 0.991 / 0.969 | Harmless for ordinary drift |

Scripts: `run_review_experiments.py`, `run_incident_scoring.py`, `run_tie_gate.py`,
`run_edge_cost_sensitivity.py`; output in the matching `results-*.txt`.

**Real AD, with ADCS modelled.** On the BloodHound CE sample, ESC1 (Authenticated
Users can enrol in vulnerable templates on a trusted CA) takes principals with a
path to Tier Zero from 34 to 64 of 99, and blast-score CV from 1.454 to 0.795,
below the gate floor: the gate would switch the graph term off. That is the
dispersion mechanism on real data, and the governance corollary in practice.

## Adaptive dispersion gate

Blast weight is scaled by the CV of blast scores across the batch being ranked, so an
uninformative term attenuates toward zero and the score falls back to severity and
threat intel. Thresholds calibrated on the sweep; the five scenarios were not used in
calibration, so they are out of sample.

**+0.019 nDCG**, concentrated in S3 where the gate was designed to help, costing
nothing elsewhere. **It does not fix S5**: there the blast scores have high dispersion
and are simply confidently wrong. The gate detects *uninformative* signals, not
*misleading* ones, and nothing here addresses the latter.

---

## Track 2: inferring criticality

Criticality inferred with no labels, on the premise that **defensive investment
reveals value**: MFA, PIM approval and conditional access impose real friction, and
nobody accepts friction for an asset they do not care about.

End to end on S1–S5 (seed 1337), inferred scores mean nDCG **0.334** against labelled
at **0.281**. Inference beating ground truth is not inference being clever: it excludes
the broadly-reachable source-code repository that drags the labelled set down.

**That headline does not generalise.** Over 40 orgs (4 archetypes × 10 seeds), inferred
criticality scores **0.319 against 0.514** labelled. The relative cutoff flagged 140–210
nodes as jewels on flat and siloed, because rescaling makes a mediocre best node look
like 1.0. An absolute cutoff calibrated on held-out seeds (`run_jewel_selection.py`,
`criticality/select.py`) fixes set size (siloed 143 → 20 nodes) and gives 0.340, a
marginal gain that cleared its pre-registered bar by 0.0004. Siloed stays poor for a
reason no cutoff can fix: with no controls deployed, ordinary shares look exactly like
the real jewels.

**End-to-end ablation** (`run_exclusivity_e2e.py`): protection −0.235 when removed
(load-bearing), exclusivity −0.008 (inert under the pre-registered rule), terminality
kept after a fresh-seed test (`run_terminality_test.py`) whose result depends on the
selection rule.

**Signal ablation across all four topologies** (change in recovery F1 when removed,
negative means the signal was helping):

| signal | tiered | flat | siloed | sprawl | mean |
|---|---|---|---|---|---|
| protection | −0.358 | +0.017 | −0.018 | −0.139 | **−0.125** |
| exclusivity | −0.194 | +0.323 | +0.639 | +0.238 | **+0.251** |
| terminality | +0.000 | +0.000 | −0.018 | −0.153 | −0.043 |
| authority | +0.000 | +0.000 | +0.001 | +0.000 | **+0.000** |
| guardedness | −0.194 | +0.000 | +0.119 | −0.051 | −0.032 |

Three consequences, one comfortable and two not.

**Protection is load-bearing**, which matters because it is the signal the whole
revealed-preference argument rests on. Largest contributor on tiered, helps on three
of four topologies. The claim survives measurement.

**Authority is inert** — exactly 0.000 on three topologies, 0.001 on the fourth, while
holding 0.20 of the weight. Set to zero.

**Exclusivity actively hurts recovery** (+0.251 mean when removed). This is *not*
acted on, deliberately: recovery F1 is not the objective, end-to-end ranking is, and a
signal can degrade set recovery while improving the ordering that reaches an analyst.
Rebalancing on recovery alone would optimise the wrong quantity. Flagged as the next
experiment rather than silently tuned away.

---

## Track 3: privilege-creep velocity

Static attack-path analysis, including every commercial implementation, asks how close
an identity is now. It cannot ask how fast it got there. An identity holding
domain-adjacent privilege for three years is probably a DBA; one that acquired it
eleven days ago is a role change or an attacker.

**Where velocity adds nothing.** With an alert on the escalated identity amid noise,
static blast radius already ranks it first, so velocity contributes +0.000. Kept
because it defines the boundary.

**Where it earns its place.** Nine alerts on identities holding *identical* admin
privilege, static blast spread exactly 0.0000. Static scores nDCG 0.500; adding
velocity scores **1.000**.

**Under bursty churn** (reorgs and project elevations, which produce the same
signature): raw velocity 2.35x separation at rank 1.0, cohort-adjusted **10.23x** at
rank 1.0 with zero false leads above the real event. Cohort adjustment divides by the
number of identities that moved the same way at the same time, exploiting the one
asymmetry available: a reorg moves a cohort, an attacker's escalation is a cohort of
one. It is evadable and should be described as raising attack cost, not as detection.

---

## Design decisions, and how to defend them

Every non-obvious choice is documented inline at the code that makes it. The ones that
get probed hardest:

**Weighted typed edges, not hop count.** `MEMBER_OF` and `CAN_RESET_PASSWORD` are both
one hop and are not remotely equivalent to an attacker. Every edge carries an
exploitation cost reflecting effort, tooling and detection risk. Without this, the
shortest path found is frequently a path no attacker would take, which means the
computed "blast radius" measures something other than blast radius.

**PIM eligible-but-not-active roles are traversable, at a surcharge.** Treating them as
unreachable understates blast radius, the more dangerous error. Treating them as free
ignores that activation requires MFA and produces a loud audit event. Cost 3.0 splits
the difference and is tunable.

**Crown-jewel-relevant betweenness, not global betweenness.** Global betweenness is
O(VE) via Brandes, infeasible above a few thousand nodes, and answers the wrong
question: paths between two unimportant nodes are irrelevant. We count the fraction of
principals whose cheapest path to their nearest crown jewel crosses each node, which
falls out of the same Dijkstra pass essentially free. This is also the answer to
"isn't this just BloodHound?" BloodHound finds paths; this ranks the nodes many paths
must cross.

**One reverse multi-source Dijkstra, not per-alert search.** Seeded at all crown jewels
on the reversed graph, giving cost-to-nearest-jewel for every node in a single
O(E log V) pass. Alerts resolve by dictionary lookup, so cost is independent of alert
volume. Criticality enters as a seed cost of −ln(criticality)/decay, making the final
score come out as exactly `criticality × exp(−decay × path_cost)`.

**Exponential decay over path cost.** Attacker effort compounds multiplicatively: each
step is another chance to fail and another chance to be detected. A linear penalty
would imply the 8th hop costs the same as the 2nd.

**Linear fusion, not a learned ranker.** Components stay independently inspectable, no
labelled training data is required, and failures trace to a specific component. The
cost is that the weights are a prior, which is why they are measured rather than
argued for.

**Exclusivity adjustment is linear and parameter-free.** A steeper penalty might
recover more of the available +0.168, but the linear form has no free parameter and
therefore cannot be accused of being fitted to this dataset.

---

## Running it

```bash
pip install -r requirements.txt --break-system-packages

python3 run_evaluation.py           # Track 1: scenarios, baselines, sensitivity, degradation
python3 run_track2.py               # Track 2: inferred criticality, recovery, signal ablation
python3 run_track3.py               # Track 3: adaptive gate and privilege-creep velocity
python3 run_robustness.py           # gate transferability + bursty churn + cohort velocity
python3 run_replication.py          # four topologies, sign-flip test (slow, ~5 min)
python3 run_reachability_sweep.py   # controlled sweep that found the real mechanism
python3 diagnose_degradation.py     # how the original anomaly was diagnosed
python3 verify_mechanism.py         # the superseded v2 hypothesis, kept for the record

# added 2026-11-28 (each states its decision rule before it runs)
PYTHONPATH=. python3 run_exclusivity_e2e.py    # O1: Track 2 signals, end-to-end (~70 s)
PYTHONPATH=. python3 run_jewel_selection.py    # O4: jewel cutoff, held-out calibration (~4 min)
PYTHONPATH=. python3 run_terminality_test.py   # O5: terminality on fresh seeds
PYTHONPATH=. python3 run_signflip_extended.py  # O2: sign-flip on 105 orgs (~2.5 min)
PYTHONPATH=. python3 run_left_limb.py          # O2: inverted-U, measured directly
PYTHONPATH=. python3 run_external.py ad_sampledata.zip   # real SharpHound graph
PYTHONPATH=. python3 run_review_experiments.py # E1-E6 robustness review (~25 s)
PYTHONPATH=. python3 run_incident_scoring.py   # incident-aware scoring, imperfect correlation
PYTHONPATH=. python3 run_tie_gate.py           # tie-share gate vs CV gate
PYTHONPATH=. python3 run_edge_cost_sensitivity.py
PYTHONPATH=. python3 run_lab.py --graph G.zip --alerts A.jsonl --truth T.csv   # real lab, see LAB.md

PYTHONPATH=. python3 tests/test_core.py   # 42 invariant and regression tests
```

### The demo

```bash
PYTHONPATH=. python3 demo.py --bloodhound ad_sampledata.zip
# writes demo/blastradar_demo.html: one self-contained file, opens offline
```

Pick a scenario, see every alert's move from its stock-SIEM rank to its BlastRadar
rank, click one for its attack path, per-edge cost and worked arithmetic, and drag
the weights to watch the queue re-rank (the head stays put; the tail moves). On load
the page checks its own ranking against the Python pipeline and says so.

**Study mode** (bottom of the page) runs a counterbalanced, timed triage task for
analyst volunteers: each participant works all five scenarios, alternating between
the stock queue and BlastRadar's, and copies out per-trial results as JSON (time to
first correct escalation, alerts opened before it, correct and wrong escalations).
Nothing is stored or sent. With five scenarios, conditions are balanced across
participants by ID, so plan for at least ten.

`ad_sampledata.zip` is SpecterOps' public BloodHound CE sample collection, not
redistributed here: https://raw.githubusercontent.com/SpecterOps/BloodHound-Docs/main/docs/assets/sample-data/ad_sampledata.zip

`run_evaluation.py` prints a fully worked example with the arithmetic spelled out.
**Verify one by hand with a calculator.** If you cannot reproduce a ranking manually,
you cannot defend it, and an analyst cannot audit it.

---

## Layout

```
blastradar/
  graph/edges.py          Edge taxonomy and exploitation costs
  graph/model.py          Time-versioned snapshots, timeline, traversal primitives
  generate/synth.py       Seeded synthetic organisation generator
  criticality/base.py     Pluggable criticality interface
  criticality/labeled.py  Analyst labels, and a degraded-inventory variant
  criticality/inferred.py Track 2: structural inference, no labels required
  criticality/adjusted.py Exclusivity adjustment (the headline fix)
  criticality/select.py   Inferred scores -> jewel set (absolute cutoff, O4)
  ingest/bloodhound.py    SharpHound JSON/zip -> GraphSnapshot, incl. ADCS ESC1 and delegation
  ingest/resolve.py       Entity resolution: SID, UPN, DOMAIN\\user, sAMAccountName, host, FQDN, DN
  lab.py                  Lab alert (JSONL) and truth (CSV) formats; see LAB.md
  scoring/blast.py        Blast-radius index, choke points, single-pass Dijkstra
  scoring/fusion.py       Score fusion, explanations, and both baselines
  alerts/schema.py        Vendor-neutral alert representation
  eval/metrics.py         nDCG, P@k, MRR, ATTFP
  eval/scenarios.py       Five scenarios, three adversarial
  eval/sensitivity.py     Weight simplex sampling, Kendall tau
  eval/mechanism.py       Topology-neutral scenarios and correlation machinery
  generate/archetypes.py  Flat, siloed and sprawl topologies for replication
  scoring/adaptive.py     Dispersion-gated blast weighting
  scoring/temporal.py     Track 3: velocity and cohort-relative velocity
  graph/reach.py          One definition of principal and reachability

demo.py                   builds demo/blastradar_demo.html (incl. analyst study mode)
run_lab.py, make_sample_lab.py, LAB.md   real-lab evaluation kit
```

---

## What the audit found

A systematic audit ran over the whole codebase after the tracks were built. It found
defects that had already produced published numbers, which is the argument for doing
it:

**The five-trial mean that was one sample.** `evolve_org` seeded its RNG from
`cfg.seed + days` only, so five "trials" of the uniform-churn arm were bit-identical.
The reported 2.10x separation was a single sample with zero variance, compared against
a bursty arm that did vary. Fixing it **reversed the conclusion**: bursty churn does
not degrade velocity, and cohort adjustment, previously rejected, is now adopted.

**Staleness discounted MFA.** The credential-staleness multiplier applied after the
control surcharges, so a leaked credential halved the cost of defeating an MFA
challenge or a human approval workflow. Measured 6x blast-score error on PIM-eligible
edges. Fixing it turned S5 from a loss into a tie.

**Exclusivity adjustment deleted the jewel set.** On the flat archetype every jewel
discounted to exactly 0.0 and vanished, so the harness reported "fix NOT HELD" from a
pipeline with no graph term at all. Now floored and renormalised, so the adjustment
weights jewels rather than deciding membership.

**Alerts on nonexistent entities scored plausibly.** An alert on `usr-9999` scored
0.55 and was explained as "no known path to any critical asset", wording identical to
a genuinely isolated real entity. Now surfaced via `entity_coverage()` and a `strict`
mode.

**Conditional access was never generated.** It was declared, costed at 1.5, and
weighted in Track 2's Protection signal, while no generator ever set it. One third of
the revealed-preference claim had no support in the data.

**`_protection` was O(V·E)**, at 99.8% of Track 2's runtime and 8.2s on a 1673-node
graph. Now O(V+E): **173x faster**.

Also fixed: three incompatible definitions of "principal" feeding the same score, five
copies of the same reachability BFS, P@k inflating on short queues, a sensitivity
analysis that reported "MODERATELY STABLE" for an empty queue, a Dijkstra rebuilt
inside a sort key (208x), and a field named `ndcg_at_10` that did not always hold
nDCG@10.

---

## Limitations

Stated plainly, because a reviewer will find them anyway and finding them first is
worth more than hiding them.

**The evaluation is synthetic.** Reproducible and free of consent and IP problems, but
synthetic. The generator is part of the experimental apparatus, so a generator biased
toward the hypothesis would invalidate everything downstream. Guards are documented in
`generate/synth.py`, but no result here is validated against a real organisation.

**Single organisation topology.** Every result comes from one generator configuration.
The headline finding should be replicated on a second, structurally different org
before it is presented as general.

**Inference over-fires on ordinary data sinks.** The terminality signal cannot
distinguish a departmental file share from a customer database, capping Track 2's
precision at low thresholds.

**Entity resolution is assumed to work.** Alerts join to graph nodes by `entity_id`.
Real SIEM alerts identify entities by UPN, SID, hostname or IP inconsistently, and
resolving those to one canonical node is a substantial engineering problem this
prototype sidesteps entirely.

**No live data.** No Entra ID ingestion, no Sentinel connector, no Neo4j backend. The
graph model is shaped so those become adapter changes rather than rewrites, but they
are not written.

**Graph staleness is unmodelled.** Group membership and PIM elevations churn
constantly. Scoring today's alert against yesterday's graph can invert a ranking, and
nothing here quantifies that risk.

**The tool is itself a high-value target.** A running BlastRadar is a precomputed
attack map next to a live alert feed. Access control, secrets management and audit
logging are design constraints, not later hardening, and none are implemented.

**No human evaluation.** Whether re-ranking improves analyst outcomes is an empirical
question about people, and nothing here answers it.

---

## Roadmap

**Track 1 (done).** Static blast-radius re-ranking, evaluated against two baselines with
adversarial scenarios and weight sensitivity analysis.

**Track 2 (done).** Criticality inferred from structure and control placement rather
than supplied. Recovery F1 0.444 on tiered; end-to-end nDCG 0.334 on S1–S5, 0.340 vs
0.514 labelled over 40 orgs.

**Track 3 (done).** Privilege-creep velocity, with a measured +0.500 nDCG gain in the
saturated case where static proximity cannot separate, and an honest null result
elsewhere.

**Adaptive gate (done).** Dispersion-gated blast weighting, +0.019 nDCG out of sample,
concentrated where it was designed to help.

**Done since the last revision.** Gate thresholds recalibrated and shown transferable
across three topologies. Non-degenerate replication built via graded jewel exposure.
Velocity measured against bursty churn, and cohort-relative velocity built, tested,
rejected, and then adopted once a seeding bug was fixed.

**Done 2026-11-28.** Exclusivity ablated end-to-end (inert). Jewel over-flagging
fixed with a held-out-calibrated cutoff. Terminality tested on fresh seeds (kept).
Sign-flip test extended to 105 orgs (not confirmed; instrument degenerate) and
replaced by a direct inverted-U test (observed). SharpHound importer, run on the
public BloodHound CE sample data. Demo page.

**Next.** Pre-register and test the top-tie-share hypothesis on fresh seeds. Address
misleading-signal cases (S5), which the dispersion gate by construction cannot. Run
on a real AD lab collection with alerts. And measure whether re-ranking improves
outcomes for actual analysts, which no amount of synthetic evaluation can answer.

---

## Moving to Claude Code

Production work belongs in Claude Code on your own machine, where the repository,
git history, a real lab and long-running services all live together.

1. Install Claude Code (https://code.claude.com/docs/en/overview), unzip this
   repository, `git init`, commit, and push to your GitHub repository.
2. `cd blastradar && claude`. `CLAUDE.md` at the root is read at the start of every
   session: it carries the commands, the baseline to check, the methodology rules
   and what must not regress. HANDOFF.md holds the full history.
3. First session: ask it to run the tests and `run_evaluation.py` and confirm the
   baseline in HANDOFF section 5 before changing anything.

## Credits

The real-AD results and the demo's real-AD section use SpecterOps' BloodHound CE
Active Directory sample data, from the BloodHound-Docs repository, licensed under
Apache-2.0 (https://github.com/SpecterOps/BloodHound-Docs). The data itself is not
redistributed here; `demo/blastradar_demo.html` embeds labels and scores derived from it.

## License

Apache License 2.0: see `LICENSE` and `NOTICE`. Copyright 2026 codekai09.

## Prior art, honestly

This is not a novel idea in the abstract. SpecterOps' BloodHound pioneered identity
attack-path graphs, and Microsoft Security Exposure Management ships attack path
analysis, critical asset classification and a choke-point view. XM Cyber, Cymulate,
Tenable Identity Exposure and the broader CTEM category all do attack-path-weighted
prioritisation commercially.

The defensible positioning is not novelty of concept. It is an open, self-hostable,
fully explainable implementation with a published adversarial evaluation, including
the cases where the approach fails and a measured account of *when* it fails, which
the commercial tools do not publish.
