"""
Synthetic organisation generator.

DESIGN NOTE (why this file matters more than it looks like it does):

The environment for this project is fully synthetic, which is a genuine
methodological advantage rather than a compromise, PROVIDED the generator is
principled. Synthetic means reproducible, shareable, and free of the consent
and IP problems that come with real organisational identity data. A reviewer
can rerun every number in this project with one seed.

But it also means the generator is now part of the experimental apparatus, and
a generator that produces topologies flattering to the hypothesis invalidates
everything downstream. Specifically, if the graph is built so that every path
to a crown jewel runs through an obvious over-privileged service account, then
"blast-radius ranking finds the over-privileged service account" is a tautology
dressed up as a result.

Guards used here:

  1. Structure comes from a plausible enterprise model (tiered admin, function
     based groups, nested membership, jump hosts), not from the scoring
     function's needs.
  2. Weaknesses are injected at a controlled RATE, not at hand-picked
     locations, so the interesting nodes are not privileged by construction.
  3. Most principals are boring. Real enterprises are mostly boring, and a
     generator producing only interesting nodes would make the ranking problem
     artificially easy.
  4. Everything is seeded. Same seed, same graph, always.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta

from ..graph.edges import EdgeAttributes, EdgeType
from ..graph.model import GraphSnapshot, Node, NodeType

DEPARTMENTS = ["finance", "eng", "sales", "hr", "ops", "legal"]


class OrgConfig:
    """Generator parameters. Every one of these is a reported experimental knob."""

    def __init__(
        self,
        n_users: int = 200,
        n_devices: int = 180,
        n_service_accounts: int = 25,
        n_resources: int = 30,
        n_jump_hosts: int = 3,
        privilege_creep_rate: float = 0.12,
        stale_credential_rate: float = 0.18,
        overprivileged_sa_rate: float = 0.20,
        mfa_coverage: float = 0.75,
        conditional_access_coverage: float = 0.55,
        seed: int = 1337,
    ) -> None:
        self.n_users = n_users
        self.n_devices = n_devices
        self.n_service_accounts = n_service_accounts
        self.n_resources = n_resources
        self.n_jump_hosts = n_jump_hosts
        self.privilege_creep_rate = privilege_creep_rate
        self.stale_credential_rate = stale_credential_rate
        self.overprivileged_sa_rate = overprivileged_sa_rate
        self.mfa_coverage = mfa_coverage
        self.conditional_access_coverage = conditional_access_coverage
        self.seed = seed


def generate_org(
    cfg: OrgConfig | None = None, timestamp: datetime | None = None
) -> GraphSnapshot:
    """Build one synthetic organisation snapshot."""
    cfg = cfg or OrgConfig()
    rng = random.Random(cfg.seed)
    ts = timestamp or datetime(2026, 8, 1, 9, 0, 0)
    g = GraphSnapshot(timestamp=ts)

    def cred_age() -> int | None:
        if rng.random() < cfg.stale_credential_rate:
            return rng.randint(400, 1500)  # past any sane rotation policy
        return rng.randint(5, 300)

    def mfa() -> bool:
        return rng.random() < cfg.mfa_coverage

    def cond_access() -> bool:
        """Conditional access policies, applied where an org would apply them.

        An audit found `conditional_access` was declared in the edge model,
        charged 1.5 in cost(), weighted in the Protection inference signal, and
        NEVER SET TRUE by any generator. One of the three controls that Track 2's
        revealed-preference claim rests on had no support in the data at all,
        which made the claim untestable rather than merely weak.
        """
        return rng.random() < cfg.conditional_access_coverage

    # ------------------------------------------------------------------
    # Tier 0: the crown jewels and the admin plane that owns them.
    # ------------------------------------------------------------------
    g.add_node(Node("res-customer-db", NodeType.RESOURCE, "Customer Records DB",
                    declared_criticality=1.0, tags={"tier": "0", "data_class": "pii"}))
    g.add_node(Node("res-payments", NodeType.RESOURCE, "Payments Ledger",
                    declared_criticality=0.95, tags={"tier": "0", "data_class": "financial"}))
    g.add_node(Node("res-source-code", NodeType.RESOURCE, "Source Code Repository",
                    declared_criticality=0.8, tags={"tier": "1", "data_class": "ip"}))
    g.add_node(Node("grp-domain-admins", NodeType.GROUP, "Domain Admins",
                    declared_criticality=0.9, tags={"tier": "0"}))
    g.add_node(Node("role-global-admin", NodeType.ROLE, "Global Administrator",
                    declared_criticality=0.9, tags={"tier": "0"}))
    g.add_node(Node("dev-dc-01", NodeType.DEVICE, "Domain Controller 01",
                    declared_criticality=0.9, tags={"tier": "0"}))

    g.add_edge("grp-domain-admins", "dev-dc-01",
               EdgeAttributes(EdgeType.ADMIN_TO, credential_age_days=cred_age()))
    g.add_edge("role-global-admin", "res-customer-db",
               EdgeAttributes(EdgeType.CAN_READ_DATA, conditional_access=cond_access()))
    g.add_edge("dev-dc-01", "res-customer-db",
               EdgeAttributes(EdgeType.CAN_READ_DATA, conditional_access=cond_access()))
    g.add_edge("grp-domain-admins", "res-payments",
               EdgeAttributes(EdgeType.CAN_READ_DATA, conditional_access=cond_access()))

    # ------------------------------------------------------------------
    # Departmental groups and a helpdesk group that will become a choke point
    # naturally, because helpdesk can reset passwords across the org. This is
    # emergent from a realistic permission, not hand-placed to be found.
    # ------------------------------------------------------------------
    for dept in DEPARTMENTS:
        g.add_node(Node(f"grp-{dept}", NodeType.GROUP, f"{dept.title()} Staff",
                        tags={"dept": dept}))
        g.add_node(Node(f"grp-{dept}-admins", NodeType.GROUP, f"{dept.title()} Admins",
                        declared_criticality=0.3, tags={"dept": dept}))
        g.add_edge(f"grp-{dept}-admins", f"grp-{dept}", EdgeAttributes(EdgeType.MEMBER_OF))

    g.add_node(Node("grp-helpdesk", NodeType.GROUP, "Service Desk", tags={"dept": "ops"}))
    g.add_node(Node("grp-server-ops", NodeType.GROUP, "Server Operators",
                    declared_criticality=0.4, tags={"dept": "ops"}))
    g.add_edge("grp-helpdesk", "grp-server-ops",
               EdgeAttributes(EdgeType.CAN_RESET_PASSWORD, credential_age_days=cred_age()))
    g.add_edge("grp-server-ops", "grp-domain-admins",
               EdgeAttributes(EdgeType.CAN_RESET_PASSWORD, mfa_required=mfa(),
                              credential_age_days=cred_age()))

    # Jump hosts: the classic bastion pattern. These become choke points
    # because that is literally their architectural purpose.
    for i in range(cfg.n_jump_hosts):
        jid = f"dev-jump-{i:02d}"
        g.add_node(Node(jid, NodeType.DEVICE, f"Jump Host {i:02d}",
                        declared_criticality=0.35, tags={"tier": "1"}))
        g.add_edge(jid, "dev-dc-01",
                   EdgeAttributes(EdgeType.CAN_PSREMOTE, mfa_required=mfa()))
        g.add_edge("grp-server-ops", jid,
                   EdgeAttributes(EdgeType.CAN_RDP, conditional_access=cond_access()))

    # ------------------------------------------------------------------
    # The bulk of the org: mostly boring users on mostly boring devices.
    # ------------------------------------------------------------------
    for i in range(cfg.n_users):
        uid = f"usr-{i:04d}"
        dept = rng.choice(DEPARTMENTS)
        g.add_node(Node(uid, NodeType.USER, f"user{i:04d}@corp.local", tags={"dept": dept}))
        g.add_edge(uid, f"grp-{dept}", EdgeAttributes(EdgeType.MEMBER_OF))

        # Privilege creep: a minority of users accumulate memberships beyond
        # their department. Applied at a rate, to random users, so the graph
        # does not conveniently concentrate privilege where we want it.
        if rng.random() < cfg.privilege_creep_rate:
            extra = rng.choice([d for d in DEPARTMENTS if d != dept])
            g.add_edge(uid, f"grp-{extra}", EdgeAttributes(EdgeType.MEMBER_OF))
            if rng.random() < 0.3:
                g.add_edge(uid, f"grp-{extra}-admins", EdgeAttributes(EdgeType.MEMBER_OF))

        if rng.random() < 0.05:
            g.add_edge(uid, "grp-helpdesk", EdgeAttributes(EdgeType.MEMBER_OF))

        # A small number of users hold PIM-eligible privileged roles.
        if rng.random() < 0.03:
            g.add_edge(uid, "role-global-admin",
                       EdgeAttributes(EdgeType.ELIGIBLE_FOR_ROLE, mfa_required=True,
                                      approval_required=rng.random() < 0.5))

    for i in range(cfg.n_devices):
        did = f"dev-wks-{i:04d}"
        g.add_node(Node(did, NodeType.DEVICE, f"WKS-{i:04d}", tags={"tier": "2"}))
        owner = f"usr-{rng.randrange(cfg.n_users):04d}"
        g.add_edge(owner, did, EdgeAttributes(EdgeType.ADMIN_TO))
        # Sessions are how credential theft actually propagates.
        if rng.random() < 0.15:
            visitor = f"usr-{rng.randrange(cfg.n_users):04d}"
            g.add_edge(did, visitor,
                       EdgeAttributes(EdgeType.HAS_SESSION_ON, credential_age_days=cred_age()))

    # ------------------------------------------------------------------
    # Service accounts: the population where over-privilege actually lives.
    # ------------------------------------------------------------------
    for i in range(cfg.n_service_accounts):
        sid = f"svc-{i:03d}"
        g.add_node(Node(sid, NodeType.SERVICE_ACCOUNT, f"svc-app-{i:03d}",
                        tags={"tier": "1"}))
        g.add_edge(sid, f"grp-{rng.choice(DEPARTMENTS)}", EdgeAttributes(EdgeType.MEMBER_OF))

        if rng.random() < cfg.overprivileged_sa_rate:
            # Over-privileged: holds an admin-plane membership it does not need.
            # Note there is NO MFA on service accounts, which is realistic and
            # is exactly why they are the preferred attacker foothold.
            target = rng.choice(["grp-server-ops", "grp-domain-admins"])
            g.add_edge(sid, target,
                       EdgeAttributes(EdgeType.MEMBER_OF, credential_age_days=cred_age()))

    # ------------------------------------------------------------------
    # Ordinary business resources, so crown jewels are not the only targets.
    # ------------------------------------------------------------------
    for i in range(cfg.n_resources):
        rid = f"res-{i:03d}"
        dept = rng.choice(DEPARTMENTS)
        g.add_node(Node(rid, NodeType.RESOURCE, f"{dept}-share-{i:03d}",
                        declared_criticality=round(rng.uniform(0.0, 0.4), 2),
                        tags={"dept": dept, "tier": "2"}))
        # Sensitive departments gate their shares; ordinary ones do not.
        g.add_edge(f"grp-{dept}", rid,
                   EdgeAttributes(EdgeType.CAN_READ_DATA,
                                  conditional_access=(dept in ("finance", "legal")
                                                      and cond_access())))

    g.add_edge("grp-eng", "res-source-code", EdgeAttributes(EdgeType.CAN_READ_DATA))
    g.add_edge("grp-finance-admins", "res-payments",
               EdgeAttributes(EdgeType.CAN_READ_DATA, mfa_required=mfa(),
                              conditional_access=cond_access()))

    return g


def evolve_org(
    base: GraphSnapshot, days: int, cfg: OrgConfig | None = None, seed_offset: int = 0
) -> GraphSnapshot:
    """Produce a later snapshot with realistic drift. Seeds Track 3.

    Drift model: memberships accumulate far more often than they are revoked
    (this is what privilege creep IS), credentials age, and occasionally a new
    admin path appears. Deliberately asymmetric, because real organisations
    grant far more readily than they revoke.
    """
    cfg = cfg or OrgConfig()
    # seed_offset exists because an audit caught this producing five bit-identical
    # "trials": with only cfg.seed and days in the seed, repeated calls with the
    # same arguments returned the same drift, and a single sample was being
    # reported as a five-trial mean with zero variance.
    rng = random.Random(cfg.seed + days + seed_offset)
    later = GraphSnapshot(timestamp=base.timestamp + timedelta(days=days))

    for node in base.nodes():
        later.add_node(node)

    for node in base.nodes():
        for dst, attrs in base.out_edges(node.node_id):
            aged = (
                None if attrs.credential_age_days is None else attrs.credential_age_days + days
            )
            # Revocation is rare.
            if rng.random() < 0.01:
                continue
            later.add_edge(
                node.node_id,
                dst,
                EdgeAttributes(
                    edge_type=attrs.edge_type,
                    mfa_required=attrs.mfa_required,
                    approval_required=attrs.approval_required,
                    conditional_access=attrs.conditional_access,
                    credential_age_days=aged,
                    stale_after_days=attrs.stale_after_days,
                ),
            )

    # Accumulation: new memberships granted over the period.
    users = [n.node_id for n in base.nodes() if n.node_type == NodeType.USER]
    n_new = int(len(users) * 0.02 * (days / 30.0))
    for _ in range(n_new):
        later.add_edge(rng.choice(users), f"grp-{rng.choice(DEPARTMENTS)}-admins",
                       EdgeAttributes(EdgeType.MEMBER_OF))

    return later


def evolve_org_bursty(
    base: GraphSnapshot, days: int, cfg: OrgConfig | None = None, seed_offset: int = 0
) -> GraphSnapshot:
    """Drift with CORRELATED, BURSTY grants rather than uniform random ones.

    DESIGN NOTE (this exists to attack Track 3's central weakness):

    `evolve_org` grants memberships independently at a uniform rate. Under that
    model, privilege-creep velocity separated a planted escalation from
    background churn at 2.10x, which looked encouraging.

    But real organisational churn is nothing like uniform. It arrives in bursts
    that are correlated in both time and target:

      REORG        Thirty people move into the same department group on the
                   same day. Every one of them gains identical transitive
                   reach, all at once.
      ONBOARDING   A cohort of new hires is granted a standard bundle.
      PROJECT      A team is temporarily granted elevated access to ship
                   something, and the grant is rarely revoked afterwards.

    Each of these produces exactly the signature velocity is supposed to flag:
    a sharp, simultaneous increase in blast radius for a set of identities. If
    velocity cannot separate a genuine escalation from a Tuesday reorg, it is
    not deployable, and the uniform-churn result was measuring the easy case.

    This is the honest test, and it is deliberately unfavourable.
    """
    cfg = cfg or OrgConfig()
    rng = random.Random(cfg.seed + days + seed_offset)
    later = GraphSnapshot(timestamp=base.timestamp + timedelta(days=days))

    for node in base.nodes():
        later.add_node(node)
    for node in base.nodes():
        for dst, attrs in base.out_edges(node.node_id):
            aged = (
                None if attrs.credential_age_days is None else attrs.credential_age_days + days
            )
            if rng.random() < 0.01:
                continue
            later.add_edge(
                node.node_id,
                dst,
                EdgeAttributes(
                    edge_type=attrs.edge_type,
                    mfa_required=attrs.mfa_required,
                    approval_required=attrs.approval_required,
                    conditional_access=attrs.conditional_access,
                    credential_age_days=aged,
                    stale_after_days=attrs.stale_after_days,
                ),
            )

    users = [n.node_id for n in base.nodes() if n.node_type == NodeType.USER]
    if not users:
        return later

    # REORG: a cohort moves into one privileged group together.
    if rng.random() < 0.7:
        cohort_size = max(3, int(len(users) * rng.uniform(0.05, 0.15)))
        cohort = rng.sample(users, min(cohort_size, len(users)))
        target = f"grp-{rng.choice(DEPARTMENTS)}-admins"
        for u in cohort:
            later.add_edge(u, target, EdgeAttributes(EdgeType.MEMBER_OF))

    # PROJECT ELEVATION: a smaller team gets admin-plane reach and keeps it.
    if rng.random() < 0.4:
        team = rng.sample(users, min(max(2, len(users) // 40), len(users)))
        for u in team:
            later.add_edge(u, "grp-server-ops", EdgeAttributes(EdgeType.MEMBER_OF))

    return later
