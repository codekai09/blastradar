"""
Structurally different organisation topologies.

DESIGN NOTE (why this file is a validity requirement, not a nice-to-have):

Every result so far came from ONE generator configuration. A finding measured on
a single synthetic topology is a property of that topology until proven
otherwise, and the headline finding (blast-radius discrimination collapses when
crown jewels are broadly reachable) is exactly the kind of claim that could be
an artifact of how `generate_org` happens to wire up group membership.

So these four archetypes are deliberately chosen to span the dimension the
finding is about: how reachable crown jewels are, and why.

  TIERED   The original. Classic enterprise admin tiering, bastion jump hosts,
           departmental groups. Jewels are moderately guarded.
  FLAT     A startup. Few groups, near-universal membership, direct grants to
           resources, no admin tiering. Jewels should be HIGHLY reachable, so
           the finding predicts poor blast-radius discrimination throughout.
  SILOED   Strong departmental separation, minimal cross-department privilege,
           jewels reachable only within their own silo. Jewels should be
           BARELY reachable, so the finding predicts strong discrimination.
  SPRAWL   Heavy service-account population with rampant over-privilege and no
           MFA. Reachability should be high but via a small number of
           non-human principals rather than broadly across users.

If the reachability/discrimination relationship holds across all four, the
finding is a property of the mechanism. If it only holds on TIERED, it is a
property of the original generator and must be reported as such.

FLAT and SILOED are the important pair: they are constructed to sit at opposite
ends of the reachability axis, which makes them a real test rather than four
samples of the same thing.
"""

from __future__ import annotations

import random
from datetime import datetime

from ..graph.edges import EdgeAttributes, EdgeType
from ..graph.model import GraphSnapshot, Node, NodeType
from .synth import DEPARTMENTS, OrgConfig, generate_org

ARCHETYPES = ("tiered", "flat", "siloed", "sprawl")


def generate(
    archetype: str, cfg: OrgConfig | None = None, timestamp: datetime | None = None
) -> GraphSnapshot:
    cfg = cfg or OrgConfig()
    if archetype == "tiered":
        # The tiered generator already has graded exposure via res-source-code
        # (broad, all of engineering) and res-payments (narrow, finance admins),
        # so it needs no additional wiring. It was the one testable topology in
        # the first replication attempt for exactly this reason.
        return generate_org(cfg, timestamp)
    if archetype == "flat":
        return _flat(cfg, timestamp)
    if archetype == "siloed":
        return _siloed(cfg, timestamp)
    if archetype == "sprawl":
        return _sprawl(cfg, timestamp)
    raise ValueError(f"unknown archetype: {archetype}")


def _crown_jewels(g: GraphSnapshot) -> None:
    """The same four crown jewels in every archetype.

    Held constant on purpose: if the jewel SET varied along with the topology,
    any difference in results would be unattributable. Only the surrounding
    structure changes.

    GRADED EXPOSURE (added after the first replication attempt failed):

    The original version wired every jewel exclusively from `grp-domain-admins`,
    which meant all jewels shared one reachability value. That made the
    within-topology correlation test DEGENERATE on three of four archetypes:
    every random jewel subset had identical max reachability, so the correlation
    was undefined rather than absent, and the replication could neither confirm
    nor refute the hypothesis.

    That was a flaw in the experimental apparatus, not in the hypothesis. Real
    organisations do not expose their crown jewels uniformly: a shared analytics
    warehouse is readable by half the company while the payments ledger is
    readable by twelve people, and both are genuinely critical. So each jewel now
    gets a distinct access path, and `_wire_graded_access` attaches them to
    groups of deliberately different breadth once each archetype has built its
    group structure.
    """
    g.add_node(Node("res-customer-db", NodeType.RESOURCE, "Customer Records DB",
                    declared_criticality=1.0, tags={"tier": "0"}))
    g.add_node(Node("res-payments", NodeType.RESOURCE, "Payments Ledger",
                    declared_criticality=0.95, tags={"tier": "0"}))
    g.add_node(Node("res-analytics", NodeType.RESOURCE, "Analytics Warehouse",
                    declared_criticality=0.7, tags={"tier": "1"}))
    g.add_node(Node("grp-domain-admins", NodeType.GROUP, "Domain Admins",
                    declared_criticality=0.9, tags={"tier": "0"}))
    # Only the admin plane reaches the most sensitive store.
    g.add_edge("grp-domain-admins", "res-customer-db", EdgeAttributes(EdgeType.CAN_READ_DATA))
    g.add_edge("grp-domain-admins", "res-payments", EdgeAttributes(EdgeType.CAN_READ_DATA))
    g.add_edge("grp-domain-admins", "res-analytics", EdgeAttributes(EdgeType.CAN_READ_DATA))


def _wire_graded_access(
    g: GraphSnapshot, broad_group: str | None, mid_group: str | None
) -> None:
    """Attach jewels to groups of differing breadth, creating reachability spread.

    Called at the END of each archetype builder, once its groups exist.
    `broad_group` should be the widest-membership group in that topology and
    `mid_group` a narrower functional one. Either may be None if the archetype
    has no such group, in which case that tier of exposure is simply absent.
    """
    if broad_group and g.has_node(broad_group):
        # High exposure: the analytics warehouse is a real crown jewel that
        # large parts of the organisation legitimately read.
        g.add_edge(broad_group, "res-analytics", EdgeAttributes(EdgeType.CAN_READ_DATA))
    if mid_group and g.has_node(mid_group):
        # Moderate exposure, and MFA-gated, because finance systems usually are.
        g.add_edge(mid_group, "res-payments",
                   EdgeAttributes(EdgeType.CAN_READ_DATA, mfa_required=True))


def _flat(cfg: OrgConfig, timestamp: datetime | None) -> GraphSnapshot:
    """Startup topology: everyone in everything, no tiering.

    Predicted by the finding to show POOR discrimination, because near-universal
    group membership makes the crown jewels reachable by almost everyone.
    """
    rng = random.Random(cfg.seed + 101)
    g = GraphSnapshot(timestamp or datetime(2026, 8, 1, 9, 0))
    _crown_jewels(g)

    g.add_node(Node("grp-everyone", NodeType.GROUP, "All Staff"))
    g.add_node(Node("grp-eng", NodeType.GROUP, "Engineering"))
    g.add_edge("grp-everyone", "grp-eng", EdgeAttributes(EdgeType.MEMBER_OF))
    # The defining feature: the general staff group reaches the admin group.
    # No MFA, no tiering. This is what "we'll fix permissions later" looks like.
    g.add_edge("grp-eng", "grp-domain-admins", EdgeAttributes(EdgeType.MEMBER_OF))

    for i in range(cfg.n_users):
        uid = f"usr-{i:04d}"
        g.add_node(Node(uid, NodeType.USER, f"user{i:04d}@startup.io"))
        g.add_edge(uid, "grp-everyone", EdgeAttributes(EdgeType.MEMBER_OF))
        if rng.random() < 0.5:
            g.add_edge(uid, "grp-eng", EdgeAttributes(EdgeType.MEMBER_OF))

    for i in range(cfg.n_devices):
        did = f"dev-wks-{i:04d}"
        g.add_node(Node(did, NodeType.DEVICE, f"laptop-{i:04d}"))
        g.add_edge(f"usr-{rng.randrange(cfg.n_users):04d}", did,
                   EdgeAttributes(EdgeType.ADMIN_TO))

    for i in range(cfg.n_service_accounts):
        sid = f"svc-{i:03d}"
        g.add_node(Node(sid, NodeType.SERVICE_ACCOUNT, f"svc-{i:03d}"))
        g.add_edge(sid, "grp-everyone", EdgeAttributes(EdgeType.MEMBER_OF))

    for i in range(cfg.n_resources):
        rid = f"res-{i:03d}"
        g.add_node(Node(rid, NodeType.RESOURCE, f"share-{i:03d}",
                        declared_criticality=round(rng.uniform(0.0, 0.3), 2)))
        g.add_edge("grp-everyone", rid, EdgeAttributes(EdgeType.CAN_READ_DATA))
    _wire_graded_access(g, "grp-everyone", "grp-eng")
    return g


def _siloed(cfg: OrgConfig, timestamp: datetime | None) -> GraphSnapshot:
    """Strict departmental separation with almost no cross-silo privilege.

    Predicted by the finding to show STRONG discrimination, because the crown
    jewels sit behind a single small, MFA-gated finance silo.
    """
    rng = random.Random(cfg.seed + 202)
    g = GraphSnapshot(timestamp or datetime(2026, 8, 1, 9, 0))
    _crown_jewels(g)

    for dept in DEPARTMENTS:
        g.add_node(Node(f"grp-{dept}", NodeType.GROUP, f"{dept.title()}",
                        tags={"dept": dept}))
        g.add_node(Node(f"grp-{dept}-adm", NodeType.GROUP, f"{dept.title()} Admins",
                        declared_criticality=0.3, tags={"dept": dept}))
        g.add_edge(f"grp-{dept}-adm", f"grp-{dept}", EdgeAttributes(EdgeType.MEMBER_OF))

    # Only finance admins reach the admin plane, and only through MFA.
    g.add_edge("grp-finance-adm", "grp-domain-admins",
               EdgeAttributes(EdgeType.MEMBER_OF, mfa_required=True, approval_required=True))

    per_dept = max(1, cfg.n_users // len(DEPARTMENTS))
    for i in range(cfg.n_users):
        uid = f"usr-{i:04d}"
        # min() rather than a modulo wrap: with n_users=200 and per_dept=33,
        # `i // per_dept` reaches 6 for the last two users and wrapped them back
        # into finance, giving it 35 members while legal got 33.
        dept = DEPARTMENTS[min(i // per_dept, len(DEPARTMENTS) - 1)]
        g.add_node(Node(uid, NodeType.USER, f"user{i:04d}@corp.local", tags={"dept": dept}))
        g.add_edge(uid, f"grp-{dept}", EdgeAttributes(EdgeType.MEMBER_OF))
        # Cross-silo leakage is rare by construction.
        if rng.random() < 0.02:
            g.add_edge(uid, f"grp-{rng.choice(DEPARTMENTS)}-adm",
                       EdgeAttributes(EdgeType.MEMBER_OF))

    for i in range(cfg.n_devices):
        did = f"dev-wks-{i:04d}"
        g.add_node(Node(did, NodeType.DEVICE, f"WKS-{i:04d}"))
        g.add_edge(f"usr-{rng.randrange(cfg.n_users):04d}", did,
                   EdgeAttributes(EdgeType.ADMIN_TO))

    for i in range(cfg.n_service_accounts):
        sid = f"svc-{i:03d}"
        dept = rng.choice(DEPARTMENTS)
        g.add_node(Node(sid, NodeType.SERVICE_ACCOUNT, f"svc-{dept}-{i:03d}"))
        g.add_edge(sid, f"grp-{dept}", EdgeAttributes(EdgeType.MEMBER_OF))

    for i in range(cfg.n_resources):
        rid = f"res-{i:03d}"
        dept = rng.choice(DEPARTMENTS)
        g.add_node(Node(rid, NodeType.RESOURCE, f"{dept}-share-{i:03d}",
                        declared_criticality=round(rng.uniform(0.0, 0.3), 2)))
        g.add_edge(f"grp-{dept}", rid, EdgeAttributes(EdgeType.CAN_READ_DATA))
    _wire_graded_access(g, "grp-eng", "grp-finance-adm")
    return g


def _sprawl(cfg: OrgConfig, timestamp: datetime | None) -> GraphSnapshot:
    """Service-account sprawl: many non-human identities, rampant over-privilege.

    Reachability should be high, but concentrated through service accounts
    rather than spread across users. Tests whether the finding is about
    reachability per se or about which population does the reaching.
    """
    rng = random.Random(cfg.seed + 303)
    g = GraphSnapshot(timestamp or datetime(2026, 8, 1, 9, 0))
    _crown_jewels(g)

    g.add_node(Node("grp-app-svc", NodeType.GROUP, "Application Services",
                    declared_criticality=0.4))
    g.add_edge("grp-app-svc", "grp-domain-admins",
               EdgeAttributes(EdgeType.MEMBER_OF, credential_age_days=900))

    for dept in DEPARTMENTS:
        g.add_node(Node(f"grp-{dept}", NodeType.GROUP, f"{dept.title()}"))

    for i in range(cfg.n_users):
        uid = f"usr-{i:04d}"
        g.add_node(Node(uid, NodeType.USER, f"user{i:04d}@corp.local"))
        g.add_edge(uid, f"grp-{rng.choice(DEPARTMENTS)}", EdgeAttributes(EdgeType.MEMBER_OF))

    # Four times the usual service-account population, most over-privileged.
    n_sa = cfg.n_service_accounts * 4
    for i in range(n_sa):
        sid = f"svc-{i:03d}"
        g.add_node(Node(sid, NodeType.SERVICE_ACCOUNT, f"svc-app-{i:03d}"))
        if rng.random() < 0.6:
            g.add_edge(sid, "grp-app-svc",
                       EdgeAttributes(EdgeType.MEMBER_OF, credential_age_days=rng.randint(400, 1200)))
        else:
            g.add_edge(sid, f"grp-{rng.choice(DEPARTMENTS)}", EdgeAttributes(EdgeType.MEMBER_OF))

    for i in range(cfg.n_devices):
        did = f"dev-srv-{i:04d}"
        g.add_node(Node(did, NodeType.DEVICE, f"SRV-{i:04d}"))
        g.add_edge(f"svc-{rng.randrange(n_sa):03d}", did, EdgeAttributes(EdgeType.ADMIN_TO))
        # Sessions on servers let user credentials be harvested.
        if rng.random() < 0.25:
            g.add_edge(did, f"usr-{rng.randrange(cfg.n_users):04d}",
                       EdgeAttributes(EdgeType.HAS_SESSION_ON))

    for i in range(cfg.n_resources):
        rid = f"res-{i:03d}"
        g.add_node(Node(rid, NodeType.RESOURCE, f"share-{i:03d}",
                        declared_criticality=round(rng.uniform(0.0, 0.3), 2)))
        g.add_edge(f"grp-{rng.choice(DEPARTMENTS)}", rid, EdgeAttributes(EdgeType.CAN_READ_DATA))
    _wire_graded_access(g, "grp-eng", "grp-app-svc")
    return g
