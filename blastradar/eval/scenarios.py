"""
Evaluation scenarios, including the ones BlastRadar should lose.

DESIGN NOTE (this is the most important file in the evaluation, and the one
most projects skip):

The circular-experiment trap works like this. You believe alerts near crown
jewels matter most. So you write attack scenarios that move toward crown
jewels. Then you rank by proximity to crown jewels. Then you report that your
ranking finds the attacks. You have proven nothing except that you can write
a scenario and a scorer that agree with each other.

The only defence is to deliberately construct cases where the hypothesis is
WRONG, run them, and report the results. Three of the five scenarios below are
adversarial: BlastRadar is expected to underperform the severity baseline on
them. If it does not underperform on any of them, that is evidence the
scenarios are too soft, not evidence the system is excellent.

In an interview, "here are the three cases where my approach loses, and here
is why" is a substantially stronger answer than any performance number. It is
also the honest one.

Each scenario returns (alerts, relevance) where relevance grades ground truth:
  2.0 = pivotal step in the intrusion
  1.0 = part of the attack chain
  0.0 = benign noise
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta

from ..alerts.schema import Alert
from ..graph.model import GraphSnapshot, NodeType


@dataclass
class Scenario:
    name: str
    description: str
    #: What we expect versus the severity-only baseline, stated BEFORE running.
    #: Pre-registering the expectation is what stops post-hoc rationalisation
    #: of whatever the numbers happen to say.
    expectation: str
    alerts: list[Alert]
    relevance: dict[str, float]


def _noise(
    snapshot: GraphSnapshot, n: int, rng: random.Random, start_idx: int = 0
) -> list[Alert]:
    """Benign background alerts on random principals.

    Severity is drawn to overlap heavily with the true positives. Real SOC
    noise is not conveniently low-severity; if it were, severity-only ranking
    would already work and this project would have no reason to exist.
    """
    principals = [
        n_.node_id
        for n_ in snapshot.nodes()
        if n_.node_type in (NodeType.USER, NodeType.DEVICE, NodeType.SERVICE_ACCOUNT)
    ]
    base = datetime(2026, 8, 2, 2, 0, 0)
    out = []
    for i in range(n):
        out.append(
            Alert(
                alert_id=f"noise-{start_idx + i:04d}",
                entity_id=rng.choice(principals),
                title=rng.choice(
                    [
                        "Suspicious PowerShell execution",
                        "Anomalous sign-in location",
                        "Multiple failed logons",
                        "Unusual process tree",
                        "LSASS access attempt",
                    ]
                ),
                severity=round(rng.uniform(0.5, 0.9), 2),
                ioc_confidence=round(rng.uniform(0.0, 0.5), 2),
                timestamp=base + timedelta(minutes=i),
            )
        )
    return out


def scenario_tier0_approach(snapshot: GraphSnapshot, seed: int = 7) -> Scenario:
    """S1 (favourable): a classic identity-path intrusion toward a crown jewel."""
    rng = random.Random(seed)
    alerts = _noise(snapshot, 60, rng)
    rel: dict[str, float] = {}

    # Find a real over-privileged service account rather than planting one.
    sa = next(
        (
            n.node_id
            for n in snapshot.nodes_of_type(NodeType.SERVICE_ACCOUNT)
            if any(d in ("grp-server-ops", "grp-domain-admins") for d, _ in snapshot.out_edges(n.node_id))
        ),
        None,
    )
    chain = [
        ("atk-01", "usr-0007", "Phishing payload executed", 0.6, 0.4, 1.0),
        ("atk-02", sa or "svc-000", "Service account credential use from new host", 0.75, 0.6, 2.0),
        ("atk-03", "grp-server-ops", "Privileged group membership change", 0.7, 0.3, 1.0),
    ]
    for aid, eid, title, sev, ioc, r in chain:
        alerts.append(
            Alert(aid, eid, title, sev, ioc, datetime(2026, 8, 2, 2, 30, 0))
        )
        rel[aid] = r

    return Scenario(
        name="S1 tier0-approach",
        description="Phish to over-privileged service account to admin group, moving toward Tier-0.",
        expectation="BlastRadar SHOULD beat severity-only. This is the hypothesis's home ground.",
        alerts=alerts,
        relevance=rel,
    )


def scenario_flat_exfil(snapshot: GraphSnapshot, seed: int = 8) -> Scenario:
    """S2 (ADVERSARIAL): high-impact theft that never approaches Tier-0.

    A sales user with legitimate access bulk-exports the CRM. No privilege
    escalation, no lateral movement, nothing near a crown jewel. Blast radius
    is structurally blind to this: the whole premise is proximity to critical
    assets, and this attack never gets close to one.

    This is the clearest failure mode of the entire approach and it must be
    reported prominently, not buried.
    """
    rng = random.Random(seed)
    alerts = _noise(snapshot, 60, rng)
    rel: dict[str, float] = {}

    chain = [
        ("atk-01", "usr-0142", "Anomalous bulk record export", 0.65, 0.1, 2.0),
        ("atk-02", "usr-0142", "Large outbound transfer to personal storage", 0.7, 0.2, 1.0),
    ]
    for aid, eid, title, sev, ioc, r in chain:
        alerts.append(Alert(aid, eid, title, sev, ioc, datetime(2026, 8, 2, 2, 30, 0)))
        rel[aid] = r

    return Scenario(
        name="S2 flat-exfil",
        description="Insider bulk-exports data using legitimate low-tier access. No path to Tier-0.",
        expectation=(
            "BlastRadar SHOULD LOSE or tie. Proximity is the wrong signal for data theft "
            "that never traverses privilege. This is a structural blind spot, not a tuning bug."
        ),
        alerts=alerts,
        relevance=rel,
    )


def scenario_legitimate_admin(snapshot: GraphSnapshot, seed: int = 9) -> Scenario:
    """S3 (ADVERSARIAL): compromised account that ALREADY sits at Tier-0.

    A domain admin's workstation is compromised. Blast radius is maximal, which
    sounds like a win, except every other domain admin alert in the noise is
    also maximal, so the signal saturates and stops discriminating. Tests
    whether the score has useful dynamic range at the top of the graph, or
    whether it just flags the admin tier and stops being informative.
    """
    rng = random.Random(seed)
    alerts = _noise(snapshot, 40, rng)
    rel: dict[str, float] = {}

    # Deliberately flood the noise with other Tier-0-adjacent alerts.
    admin_ids = [
        n.node_id
        for n in snapshot.nodes()
        if any(d == "grp-domain-admins" for d, _ in snapshot.out_edges(n.node_id))
    ][:12]
    for i, aid_node in enumerate(admin_ids):
        alerts.append(
            Alert(
                f"noise-admin-{i:03d}",
                aid_node,
                "Privileged account activity",
                round(rng.uniform(0.55, 0.85), 2),
                round(rng.uniform(0.0, 0.3), 2),
                datetime(2026, 8, 2, 2, 15, 0),
            )
        )

    if admin_ids:
        alerts.append(
            Alert("atk-01", admin_ids[0], "Credential dumping detected", 0.8, 0.85,
                  datetime(2026, 8, 2, 2, 40, 0))
        )
        rel["atk-01"] = 2.0

    return Scenario(
        name="S3 saturated-tier0",
        description="Real intrusion at Tier-0 amid many benign Tier-0 alerts. Tests dynamic range.",
        expectation=(
            "BlastRadar likely TIES severity-only. When everything in contention is equally "
            "close to the crown jewels, proximity carries no information and the fused score "
            "collapses back toward severity plus threat intel."
        ),
        alerts=alerts,
        relevance=rel,
    )


def scenario_choke_point(snapshot: GraphSnapshot, seed: int = 10) -> Scenario:
    """S4 (favourable): activity on a bastion crossed by many attack paths."""
    rng = random.Random(seed)
    alerts = _noise(snapshot, 60, rng)
    rel: dict[str, float] = {}

    alerts.append(
        Alert("atk-01", "dev-jump-00", "Unexpected service installation", 0.55, 0.3,
              datetime(2026, 8, 2, 2, 35, 0))
    )
    rel["atk-01"] = 2.0

    return Scenario(
        name="S4 choke-point",
        description="Low-severity alert on a jump host that many privilege paths traverse.",
        expectation=(
            "BlastRadar SHOULD beat severity-only substantially. Severity 0.55 buries this "
            "under the 0.9 noise; the choke-point term is what should surface it."
        ),
        alerts=alerts,
        relevance=rel,
    )


def scenario_decoy_proximity(snapshot: GraphSnapshot, seed: int = 11) -> Scenario:
    """S5 (ADVERSARIAL): noise concentrated near crown jewels, attack far away.

    The nastiest case, and a realistic one: privileged infrastructure is
    noisy infrastructure. Backup jobs, scanners, and patch agents generate
    constant benign alerts right next to the crown jewels, while the real
    intrusion starts at the edge. BlastRadar's prior actively works against it
    here, so it should perform WORSE than severity-only.
    """
    rng = random.Random(seed)
    alerts = _noise(snapshot, 30, rng)
    rel: dict[str, float] = {}

    near_jewel = [
        n.node_id
        for n in snapshot.nodes()
        if any(d in ("grp-domain-admins", "grp-server-ops", "dev-dc-01")
               for d, _ in snapshot.out_edges(n.node_id))
    ][:20]
    for i, nid in enumerate(near_jewel):
        alerts.append(
            Alert(f"noise-nearjewel-{i:03d}", nid, "Backup agent anomaly",
                  round(rng.uniform(0.5, 0.7), 2), round(rng.uniform(0.0, 0.2), 2),
                  datetime(2026, 8, 2, 2, 10, 0))
        )

    alerts.append(
        Alert("atk-01", "dev-wks-0031", "Novel malware family detected", 0.85, 0.9,
              datetime(2026, 8, 2, 2, 45, 0))
    )
    rel["atk-01"] = 2.0

    return Scenario(
        name="S5 decoy-proximity",
        description="Benign noise clustered near crown jewels; the real attack sits at the edge.",
        expectation=(
            "BlastRadar SHOULD LOSE. Privileged infrastructure is noisy infrastructure, and "
            "the blast-radius prior amplifies exactly that noise. Quantifying this cost is "
            "the point of the scenario."
        ),
        alerts=alerts,
        relevance=rel,
    )


ALL_SCENARIOS = [
    scenario_tier0_approach,
    scenario_flat_exfil,
    scenario_legitimate_admin,
    scenario_choke_point,
    scenario_decoy_proximity,
]
