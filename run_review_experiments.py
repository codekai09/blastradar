#!/usr/bin/env python3
"""Experiments for the feasibility / viability review (2026-11-28).

Each experiment's prediction and decision rule is written here BEFORE the first
run. Nothing below is tuned after seeing results; if a rule turns out badly
chosen, that is reported, not repaired.

E1  ROBUSTNESS OF THE TRACK 1 HEADLINE. "2 win / 3 tie / 0 loss vs severity-only"
    and "severity+IOC beats BlastRadar on mean" rest on five scenarios, one org,
    one noise draw each. Re-run every scenario on 10 org seeds x 20 noise seeds
    (200 runs per scenario).
    RULE: "no losses vs severity-only" SURVIVES iff every scenario's mean nDCG
    delta vs severity-only is >= -0.01. S1 "win" SURVIVES iff its 95% bootstrap
    CI for the delta excludes 0.

E2  EARLY-STAGE BLIND SPOT. Initial access usually lands on a low-privilege
    identity, which BlastRadar ranks low by design. In S1 the phished user has no
    graph path to the later service-account alert, so no graph method can link
    them; only alert correlation can.
    PREDICTION: BlastRadar ranks S1's phishing alert (atk-01) WORSE than
    severity-only on average. UPPER-BOUND FIX: if the SIEM had already grouped
    the chain into one incident, score each alert with the incident's maximum
    blast. Reported as a bound, since it assumes perfect correlation.

E3  EXPECTED-LOSS FUSION. Additive fusion lets a benign high-impact alert outrank
    a malicious low-impact one (S5). Risk is likelihood x impact.
    FORMULA (fixed now): L = 0.6*severity + 0.4*ioc (the sev+IOC baseline);
    I = 0.25 + 0.75*max(blast, choke); score = L * I.
    RULE: offer it as an option iff its mean nDCG over all E1 runs is >= the
    additive mean + 0.02 AND no scenario's mean falls by > 0.05. Also compared
    to severity+IOC, the baseline that currently wins.

E4  SCALE. Real queues hold ~960 alerts a day, not 60. S1 with 60, 1,000 and
    3,000 noise alerts, 20 noise seeds each.
    PREDICTION: severity-only ATTFP grows roughly in proportion to queue size;
    BlastRadar ATTFP grows much more slowly.

E4b ADDED AFTER E1 SHOWED S5 LOSING (so: reported, no rule). E4 draws noise
    uniformly over principals. Real false positives likely cluster on privileged
    infrastructure. Repeat the 1,000-alert queue with a fraction f of noise placed
    on the top decile of principals by blast score, f in {0, 0.25, 0.5}.

E5  GRAPH STALENESS. Score today's alerts (S1, built on a graph evolved k days)
    with the day-0 graph. k in {7, 30, 90}, 10 evolution seeds each.
    REPORTED, NO RULE: Kendall tau between stale and fresh rankings, top-10
    overlap, and change in ATTFP.

E6  O6, TOP-TIE SHARE VS CV. Fresh seeds 4000-4009, archetypes tiered, siloed,
    sprawl, leak levels as run_left_limb.py.
    RULE: CONFIRMED iff pooled |r(tie share, nDCG)| > |r(CV, nDCG)| AND that holds
    within at least 2 of 3 archetypes.
"""

from __future__ import annotations

import random
import statistics

from blastradar.criticality.base import crown_jewels
from blastradar.criticality.labeled import LabeledCriticality
from blastradar.eval.mechanism import mean_quality, pearson, principals
from blastradar.eval.metrics import evaluate_ranking
from blastradar.eval.scenarios import ALL_SCENARIOS, _noise, scenario_tier0_approach
from blastradar.generate.synth import OrgConfig, evolve_org, generate_org
from blastradar.scoring.blast import build_index
from blastradar.scoring.fusion import rank_alerts, rank_severity_only, rank_severity_plus_ioc

BAR = "=" * 78
ORG_SEEDS = tuple(range(1337, 1347))
NOISE_SEEDS = tuple(range(20))


def ids(scored):
    return [s.alert_id for s in scored]


def rank_expected_loss(alerts, idx):
    def score(a):
        L = 0.6 * a.severity + 0.4 * a.ioc_confidence
        I = 0.25 + 0.75 * max(idx.score_for(a.entity_id), idx.choke_for(a.entity_id))
        return L * I
    return sorted(alerts, key=lambda a: (-score(a), -a.severity, a.alert_id))


def rank_incident_bound(alerts, g, idx, chain: set[str]):
    """Every alert in the (perfectly correlated) chain gets the chain's max blast."""
    top = max(idx.score_for(a.entity_id) for a in alerts if a.alert_id in chain)
    scored = rank_alerts(alerts, g, idx)
    out = []
    for s in scored:
        sc = s.score
        if s.alert_id in chain:
            sc += 0.35 / 0.9 * (top - s.components["blast_radius"])  # same normalised weight as blast
        out.append((sc, s.alert.severity, s.alert_id))
    out.sort(key=lambda t: (-t[0], -t[1], t[2]))
    return [t[2] for t in out]


def boot_ci(xs, n=2000, seed=0):
    rng = random.Random(seed)
    means = sorted(statistics.mean(rng.choices(xs, k=len(xs))) for _ in range(n))
    return means[int(0.025 * n)], means[int(0.975 * n)]


def e1_e2_e3():
    print(BAR)
    print("E1/E3: TRACK 1 HEADLINE ACROSS 10 ORGS x 20 NOISE DRAWS (200 runs/scenario)")
    print(BAR)
    rows = {}
    phish = {"severity": [], "sevioc": [], "blastradar": [], "incident": []}
    for org in ORG_SEEDS:
        g = generate_org(OrgConfig(seed=org))
        idx = build_index(g, crown_jewels(LabeledCriticality(), g, threshold=0.5))
        for build in ALL_SCENARIOS:
            for ns in NOISE_SEEDS:
                sc = build(g, seed=1000 + ns)
                r = {
                    "sev": evaluate_ranking(ids(rank_severity_only(sc.alerts)), sc.relevance),
                    "sevioc": evaluate_ranking(ids(rank_severity_plus_ioc(sc.alerts)), sc.relevance),
                    "br": evaluate_ranking(ids(rank_alerts(sc.alerts, g, idx)), sc.relevance),
                    "el": evaluate_ranking([a.alert_id for a in rank_expected_loss(sc.alerts, idx)],
                                           sc.relevance),
                }
                rows.setdefault(sc.name, []).append({k: v.ndcg for k, v in r.items()})
                if sc.name.startswith("S1"):
                    pos = lambda order: order.index("atk-01") + 1
                    phish["severity"].append(pos(ids(rank_severity_only(sc.alerts))))
                    phish["sevioc"].append(pos(ids(rank_severity_plus_ioc(sc.alerts))))
                    phish["blastradar"].append(pos(ids(rank_alerts(sc.alerts, g, idx))))
                    phish["incident"].append(pos(rank_incident_bound(
                        sc.alerts, g, idx, {"atk-01", "atk-02", "atk-03"})))

    print(f"  {'scenario':<22}{'sev':>7}{'sev+IOC':>9}{'BR':>7}{'E-loss':>8}"
          f"{'BR-sev':>9}{'95% CI':>18}{'W/T/L':>12}")
    surv_noloss, surv_s1 = True, False
    tot = {"sev": [], "sevioc": [], "br": [], "el": []}
    worst_el_drop = 0.0
    for name, rs in rows.items():
        m = {k: statistics.mean(r[k] for r in rs) for k in ("sev", "sevioc", "br", "el")}
        for k in tot:
            tot[k] += [r[k] for r in rs]
        d = [r["br"] - r["sev"] for r in rs]
        lo, hi = boot_ci(d)
        w = sum(x > 1e-9 for x in d); l = sum(x < -1e-9 for x in d); t = len(d) - w - l
        print(f"  {name:<22}{m['sev']:>7.3f}{m['sevioc']:>9.3f}{m['br']:>7.3f}{m['el']:>8.3f}"
              f"{statistics.mean(d):>+9.3f}  [{lo:+.3f},{hi:+.3f}]{f'{w}/{t}/{l}':>12}")
        if statistics.mean(d) < -0.01:
            surv_noloss = False
        if name.startswith("S1") and lo > 0:
            surv_s1 = True
        worst_el_drop = min(worst_el_drop, m["el"] - m["br"])
    mt = {k: statistics.mean(v) for k, v in tot.items()}
    print(f"  {'MEAN (1000 runs)':<22}{mt['sev']:>7.3f}{mt['sevioc']:>9.3f}{mt['br']:>7.3f}{mt['el']:>8.3f}")

    print("\n  E1 VERDICT")
    print(f"    'no losses vs severity-only': {'SURVIVES' if surv_noloss else 'DOES NOT SURVIVE'}")
    print(f"    'S1 win'                    : {'SURVIVES' if surv_s1 else 'DOES NOT SURVIVE'}")
    print(f"    sev+IOC vs BlastRadar mean  : {mt['sevioc']:.3f} vs {mt['br']:.3f}")

    print("\n  E3 VERDICT (expected-loss fusion)")
    gain = mt["el"] - mt["br"]
    ok = gain >= 0.02 and worst_el_drop >= -0.05
    print(f"    mean {mt['el']:.3f} vs additive {mt['br']:.3f} ({gain:+.3f}); worst scenario "
          f"{worst_el_drop:+.3f}; vs sev+IOC {mt['el'] - mt['sevioc']:+.3f}")
    print(f"    {'OFFER as an option' if ok else 'DO NOT ADOPT'}")

    print("\n" + BAR)
    print("E2: WHERE DOES S1's INITIAL-ACCESS ALERT (phish on a low-privilege user) LAND?")
    print(BAR)
    for k, v in phish.items():
        print(f"    {k:<12} mean rank {statistics.mean(v):6.1f}   median {statistics.median(v):5.1f}"
              f"   in top 10: {sum(x <= 10 for x in v)}/{len(v)}")
    worse = statistics.mean(phish["blastradar"]) > statistics.mean(phish["severity"])
    print(f"    PREDICTION (BlastRadar ranks it worse than severity-only): "
          f"{'CONFIRMED' if worse else 'NOT CONFIRMED'}")
    print("    'incident' is an UPPER BOUND: it assumes the SIEM already correlated the chain.")


def e4():
    print("\n" + BAR)
    print("E4: SCALE (S1, org 1337, 20 noise seeds)")
    print(BAR)
    g = generate_org(OrgConfig())
    idx = build_index(g, crown_jewels(LabeledCriticality(), g, threshold=0.5))
    print(f"  {'noise alerts':>12}{'sev ATTFP':>11}{'sev+IOC':>9}{'BR ATTFP':>10}{'BR nDCG':>9}")
    for extra in (0, 940, 2940):
        a_s, a_i, a_b, n_b = [], [], [], []
        for ns in NOISE_SEEDS:
            sc = scenario_tier0_approach(g, seed=1000 + ns)
            alerts = sc.alerts + (_noise(g, extra, random.Random(5000 + ns), start_idx=60) if extra else [])
            a_s.append(evaluate_ranking(ids(rank_severity_only(alerts)), sc.relevance).attfp)
            a_i.append(evaluate_ranking(ids(rank_severity_plus_ioc(alerts)), sc.relevance).attfp)
            rb = evaluate_ranking(ids(rank_alerts(alerts, g, idx)), sc.relevance)
            a_b.append(rb.attfp); n_b.append(rb.ndcg)
        print(f"  {60 + extra:>12}{statistics.mean(a_s):>11.1f}{statistics.mean(a_i):>9.1f}"
              f"{statistics.mean(a_b):>10.1f}{statistics.mean(n_b):>9.3f}")


def e4b():
    from blastradar.alerts.schema import Alert
    print("\n" + BAR)
    print("E4b: SCALE WITH NOISE CONCENTRATED ON PRIVILEGED ACCOUNTS (1,000 alerts, S1)")
    print(BAR)
    g = generate_org(OrgConfig())
    idx = build_index(g, crown_jewels(LabeledCriticality(), g, threshold=0.5))
    ps = sorted(principals(g), key=lambda p: (-idx.score_for(p), p))
    hot = ps[: max(1, len(ps) // 10)]
    print(f"  {'f on top decile':>16}{'sev ATTFP':>11}{'sev+IOC':>9}{'BR ATTFP':>10}{'BR nDCG':>9}")
    for f in (0.0, 0.25, 0.5):
        a_s, a_i, a_b, n_b = [], [], [], []
        for ns in NOISE_SEEDS:
            rng = random.Random(7000 + ns)
            sc = scenario_tier0_approach(g, seed=1000 + ns)
            extra = _noise(g, 940, rng, start_idx=60)
            extra = [Alert(a.alert_id, rng.choice(hot) if rng.random() < f else a.entity_id, a.title,
                           a.severity, a.ioc_confidence, a.timestamp) for a in extra]
            alerts = sc.alerts + extra
            a_s.append(evaluate_ranking(ids(rank_severity_only(alerts)), sc.relevance).attfp)
            a_i.append(evaluate_ranking(ids(rank_severity_plus_ioc(alerts)), sc.relevance).attfp)
            rb = evaluate_ranking(ids(rank_alerts(alerts, g, idx)), sc.relevance)
            a_b.append(rb.attfp); n_b.append(rb.ndcg)
        print(f"  {f:>16.2f}{statistics.mean(a_s):>11.1f}{statistics.mean(a_i):>9.1f}"
              f"{statistics.mean(a_b):>10.1f}{statistics.mean(n_b):>9.3f}")


def kendall(a, b):
    pos = {x: i for i, x in enumerate(b)}
    seq = [pos[x] for x in a]
    n = len(seq); c = d = 0
    for i in range(n):
        for j in range(i + 1, n):
            if seq[i] < seq[j]: c += 1
            elif seq[i] > seq[j]: d += 1
    return (c - d) / (c + d) if c + d else 1.0


def e5():
    print("\n" + BAR)
    print("E5: GRAPH STALENESS (alerts on a graph evolved k days; scored with day 0)")
    print(BAR)
    base = generate_org(OrgConfig())
    idx0 = build_index(base, crown_jewels(LabeledCriticality(), base, threshold=0.5))
    print(f"  {'k days':>7}{'tau':>8}{'top-10 overlap':>16}{'ATTFP fresh':>13}{'ATTFP stale':>13}")
    for k in (7, 30, 90):
        taus, ov, af, ast = [], [], [], []
        for s in range(10):
            g = evolve_org(base, k, seed_offset=s)
            idx = build_index(g, crown_jewels(LabeledCriticality(), g, threshold=0.5))
            sc = scenario_tier0_approach(g, seed=1000 + s)
            fresh = ids(rank_alerts(sc.alerts, g, idx))
            stale = ids(rank_alerts(sc.alerts, base, idx0))
            taus.append(kendall(fresh, stale))
            ov.append(len(set(fresh[:10]) & set(stale[:10])))
            af.append(evaluate_ranking(fresh, sc.relevance).attfp)
            ast.append(evaluate_ranking(stale, sc.relevance).attfp)
        print(f"  {k:>7}{statistics.mean(taus):>8.3f}{statistics.mean(ov):>13.1f}/10"
              f"{statistics.mean(af):>13.1f}{statistics.mean(ast):>13.1f}")
    print("  Note: evolve_org drift is modest by design; a planted escalation (Track 3) is")
    print("  the case where staleness is fatal, since the stale graph cannot see it at all.")


def e6():
    from run_left_limb import LEAKS
    from run_signflip_extended import leaky

    print("\n" + BAR)
    print("E6: O6, TOP-TIE SHARE VS CV (fresh seeds 4000-4009)")
    print(BAR)
    per = {}
    for arch in ("tiered", "siloed", "sprawl"):
        pts = []
        for p in LEAKS:
            for seed in range(4000, 4010):
                g = leaky(arch, p, seed)
                truth = crown_jewels(LabeledCriticality(), g, threshold=0.5)
                idx = build_index(g, truth)
                xs = [idx.score_for(q) for q in principals(g)]
                m, mx = statistics.mean(xs), max(xs)
                cv = statistics.pstdev(xs) / m if m > 1e-9 else 0.0
                tie = sum(abs(x - mx) < 1e-9 for x in xs) / len(xs)
                nd = mean_quality(g, truth, trials=8)[0]
                pts.append((cv, tie, nd))
        per[arch] = pts
        rc = pearson([(c, n) for c, _, n in pts]); rt = pearson([(t, n) for _, t, n in pts])
        print(f"  {arch:<8} n={len(pts):>3}  r(CV,nDCG) {rc:+.3f}   r(tie,nDCG) {rt:+.3f}")
    allp = [x for v in per.values() for x in v]
    rc = pearson([(c, n) for c, _, n in allp]); rt = pearson([(t, n) for _, t, n in allp])
    wins = sum(abs(pearson([(t, n) for _, t, n in v])) > abs(pearson([(c, n) for c, _, n in v]))
               for v in per.values())
    print(f"  pooled   n={len(allp)}  r(CV,nDCG) {rc:+.3f}   r(tie,nDCG) {rt:+.3f}")
    ok = abs(rt) > abs(rc) and wins >= 2
    print(f"  VERDICT: {'CONFIRMED' if ok else 'NOT CONFIRMED'} (tie share stronger in {wins}/3 archetypes)")


if __name__ == "__main__":
    e1_e2_e3()
    e4()
    e4b()
    e5()
    e6()
