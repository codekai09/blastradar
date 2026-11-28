#!/usr/bin/env python3
"""Review item 1: incident-level scoring under IMPERFECT SIEM correlation.

E2 (run_review_experiments.py) showed S1's initial-access phish ranks ~38th and
reaches the top 10 in 133/200 runs only under PERFECT correlation. Real SIEM
correlation misses links and merges unrelated alerts. This measures what is
left of the benefit when it does.

CORRELATION MODEL (fixed before the first run), per scenario instance:
  * each true-positive alert joins the attack's incident with probability
    `recall`, otherwise it stands alone;
  * each noise alert is wrongly merged into the attack's incident with
    probability `false_merge`; the rest are grouped among themselves into
    random incidents of 1-3 alerts (benign incidents inherit too).
  Settings: (1.0, 0.00) perfect, (0.8, 0.05) realistic, (0.6, 0.10) poor,
  (0.4, 0.20) bad. 10 org seeds x 20 noise seeds x S1-S5 = 1,000 runs each.

PRE-REGISTERED RULE: offer incident-aware ranking (on whenever the SIEM supplies
incident IDs) iff at the REALISTIC setting mean nDCG over all 1,000 runs is
>= plain BlastRadar + 0.02 AND no scenario's mean falls by more than 0.05.
"""

from __future__ import annotations

import random
import statistics
from dataclasses import replace

from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.metrics import evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS
from blastradar.generate.synth import OrgConfig, generate_org
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import rank_alerts, rank_severity_plus_ioc

BAR = "=" * 78
ORG_SEEDS = tuple(range(1337, 1347))
NOISE_SEEDS = tuple(range(20))
SETTINGS = {"perfect": (1.0, 0.0), "realistic": (0.8, 0.05), "poor": (0.6, 0.10), "bad": (0.4, 0.20)}


def correlate(alerts, relevance, recall, false_merge, rng):
    out, pool = [], []
    for a in alerts:
        if relevance.get(a.alert_id, 0) > 0:
            out.append(replace(a, incident_id="inc-attack" if rng.random() < recall else f"solo-{a.alert_id}"))
        elif rng.random() < false_merge:
            out.append(replace(a, incident_id="inc-attack"))
        else:
            pool.append(a)
    rng.shuffle(pool)
    i = k = 0
    while i < len(pool):
        size = rng.randint(1, 3)
        out += [replace(a, incident_id=f"inc-{k}") for a in pool[i:i + size]]
        i += size
        k += 1
    return out


def main() -> None:
    print(BAR)
    print("INCIDENT-LEVEL SCORING UNDER IMPERFECT CORRELATION")
    print(BAR)
    res = {s: {} for s in SETTINGS}
    base, sevioc = {}, {}
    phish = {s: [] for s in SETTINGS}
    phish_plain = []
    for org in ORG_SEEDS:
        g = generate_org(OrgConfig(seed=org))
        idx = build_index(g, crown_jewels(LabeledCriticality(), g, threshold=0.5))
        for build in ALL_SCENARIOS:
            for ns in NOISE_SEEDS:
                sc = build(g, seed=1000 + ns)
                plain = [s.alert_id for s in rank_alerts(sc.alerts, g, idx)]
                base.setdefault(sc.name, []).append(evaluate_ranking(plain, sc.relevance).ndcg)
                sevioc.setdefault(sc.name, []).append(
                    evaluate_ranking([s.alert_id for s in rank_severity_plus_ioc(sc.alerts)], sc.relevance).ndcg)
                if sc.name.startswith("S1"):
                    phish_plain.append(plain.index("atk-01") + 1)
                for name, (rec, fm) in SETTINGS.items():
                    rng = random.Random(org * 1000 + ns * 7 + list(SETTINGS).index(name))
                    al = correlate(sc.alerts, sc.relevance, rec, fm, rng)
                    order = [s.alert_id for s in rank_alerts(al, g, idx, incident_aware=True)]
                    res[name].setdefault(sc.name, []).append(evaluate_ranking(order, sc.relevance).ndcg)
                    if sc.name.startswith("S1"):
                        phish[name].append(order.index("atk-01") + 1)

    names = list(base)
    print(f"  {'scenario':<22}{'sev+IOC':>9}{'plain BR':>10}" + "".join(f"{s:>11}" for s in SETTINGS))
    for n in names:
        print(f"  {n:<22}{statistics.mean(sevioc[n]):>9.3f}{statistics.mean(base[n]):>10.3f}"
              + "".join(f"{statistics.mean(res[s][n]):>11.3f}" for s in SETTINGS))
    allm = lambda d: statistics.mean(x for v in d.values() for x in v)
    print(f"  {'MEAN':<22}{allm(sevioc):>9.3f}{allm(base):>10.3f}" + "".join(f"{allm(res[s]):>11.3f}" for s in SETTINGS))

    print("\n  S1 initial-access phish: mean rank / runs in top 10")
    print(f"    plain BlastRadar  {statistics.mean(phish_plain):6.1f}   {sum(r <= 10 for r in phish_plain)}/200")
    for s in SETTINGS:
        print(f"    {s:<17} {statistics.mean(phish[s]):6.1f}   {sum(r <= 10 for r in phish[s])}/200")

    gain = allm(res["realistic"]) - allm(base)
    worst = min(statistics.mean(res["realistic"][n]) - statistics.mean(base[n]) for n in names)
    print("\n" + BAR)
    print("VERDICT (pre-registered, realistic setting)")
    print(BAR)
    print(f"  mean gain {gain:+.3f} (need >= +0.02); worst scenario {worst:+.3f} (need >= -0.05)")
    print("  OFFER incident-aware ranking." if gain >= 0.02 and worst >= -0.05
          else "  DO NOT OFFER. Correlation noise eats the benefit.")


if __name__ == "__main__":
    main()
