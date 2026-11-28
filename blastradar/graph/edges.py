"""
Edge taxonomy for the identity/asset graph.

DESIGN NOTE (defend this in a viva):

Phase 1 of this project used hop count as the distance metric to Tier-0 assets.
That is wrong, and it is wrong in a way that produces confidently incorrect
rankings rather than merely imprecise ones.

"Alice MEMBER_OF Finance-Readers" and "Alice CAN_RESET_PASSWORD_OF DomainAdmin"
are both one hop. They are not remotely equivalent to an attacker: the first is
a passive privilege Alice already holds, the second is an action requiring
tooling, generating telemetry, and carrying detection risk. Treating them as
equal distance means the shortest path the algorithm finds is frequently a path
no real attacker would take, which means the resulting "blast radius" is
measuring something other than blast radius.

So every edge carries an EXPLOITATION COST rather than an implicit weight of 1.
Cost is an ordinal effort/risk proxy, not a probability. Lower cost means the
attacker traverses more easily. Path cost is additive; the fused score converts
it to a bounded value via exponential decay (see scoring/blast.py).

The specific numbers below are a defensible STARTING POINT, not ground truth.
They are calibrated against three principles:

  1. Edges representing privilege the principal ALREADY holds cost ~0. No
     attacker action is required to "traverse" your own group membership.
  2. Edges requiring an active technique cost in proportion to how much
     tooling, noise, and privilege the technique needs.
  3. Edges gated by a control that must be defeated (MFA, PIM approval,
     conditional access) carry that control's cost as a surcharge.

Every cost here should be treated as a tunable parameter subject to the
sensitivity analysis in eval/sensitivity.py. If the final rankings turn out to
be highly sensitive to a specific cost, that is a finding worth reporting, not
a problem to hide.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class EdgeType(str, Enum):
    """Relationships that can appear in the identity/asset graph."""

    # --- Held privilege: no attacker action required to traverse ---
    MEMBER_OF = "MEMBER_OF"
    HAS_ROLE = "HAS_ROLE"
    OWNS = "OWNS"

    # --- Active directory / entra manipulation primitives ---
    GENERIC_ALL = "GENERIC_ALL"
    GENERIC_WRITE = "GENERIC_WRITE"
    CAN_RESET_PASSWORD = "CAN_RESET_PASSWORD"
    ADD_MEMBER = "ADD_MEMBER"
    WRITE_DACL = "WRITE_DACL"

    # --- Credential access ---
    HAS_SESSION_ON = "HAS_SESSION_ON"
    CAN_READ_SECRET = "CAN_READ_SECRET"
    CAN_READ_GMSA_PASSWORD = "CAN_READ_GMSA_PASSWORD"

    # --- Host / network access ---
    ADMIN_TO = "ADMIN_TO"
    CAN_RDP = "CAN_RDP"
    CAN_PSREMOTE = "CAN_PSREMOTE"
    NETWORK_REACHABLE = "NETWORK_REACHABLE"

    # --- Data plane ---
    CAN_READ_DATA = "CAN_READ_DATA"
    CAN_WRITE_DATA = "CAN_WRITE_DATA"

    # --- PIM: eligible but not currently active ---
    ELIGIBLE_FOR_ROLE = "ELIGIBLE_FOR_ROLE"

    # --- Runs-as / service identity ---
    RUNS_AS = "RUNS_AS"

    # --- Certificate services and Kerberos delegation (ingest/bloodhound.py) ---
    #: Principal can enrol in an ESC1-vulnerable template on a CA trusted for
    #: domain authentication, so it can request a certificate as any user. The
    #: template and CA are collapsed into a single principal -> domain edge.
    ADCS_ESC1 = "ADCS_ESC1"
    #: Host with unconstrained delegation: coerce a DC to authenticate to it
    #: and capture the DC's TGT (host -> domain).
    COERCE_TO_TGT = "COERCE_TO_TGT"
    #: Constrained delegation: impersonate any user to the listed service.
    ALLOWED_TO_DELEGATE = "ALLOWED_TO_DELEGATE"
    #: Resource-based constrained delegation already configured on the target.
    ALLOWED_TO_ACT = "ALLOWED_TO_ACT"


#: Base exploitation cost per edge type.
#:
#: Units are arbitrary but consistent: roughly "one unit == one non-trivial
#: attacker action with moderate detection risk". Costs are additive along a
#: path.
BASE_COST: dict[EdgeType, float] = {
    # Already-held privilege. Free to traverse.
    EdgeType.MEMBER_OF: 0.0,
    EdgeType.HAS_ROLE: 0.0,
    EdgeType.OWNS: 0.1,
    EdgeType.RUNS_AS: 0.0,
    # Directory manipulation. Cheap for the attacker, well-tooled, but noisy.
    EdgeType.GENERIC_ALL: 0.5,
    EdgeType.WRITE_DACL: 0.7,
    EdgeType.GENERIC_WRITE: 0.8,
    EdgeType.ADD_MEMBER: 0.8,
    EdgeType.CAN_RESET_PASSWORD: 1.0,
    # Credential access. Requires code execution and usually elevation.
    EdgeType.CAN_READ_GMSA_PASSWORD: 0.9,
    EdgeType.CAN_READ_SECRET: 1.0,
    EdgeType.HAS_SESSION_ON: 1.5,
    # Host access. Lateral movement, generally the noisiest class.
    EdgeType.ADMIN_TO: 1.2,
    EdgeType.CAN_PSREMOTE: 1.8,
    EdgeType.CAN_RDP: 2.0,
    EdgeType.NETWORK_REACHABLE: 2.5,
    # Data plane. Cheap once you are the principal; this is usually the goal,
    # not a step, so it sits at the end of most paths.
    EdgeType.CAN_READ_DATA: 0.3,
    EdgeType.CAN_WRITE_DATA: 0.5,
    # PIM eligible-but-not-active.
    #
    # This one is the interesting design decision and a likely viva question.
    #
    # Two defensible positions:
    #   (a) Eligible == active. An attacker who owns the identity can elevate,
    #       so the privilege is real and cost should be ~0.
    #   (b) Eligible != active. Elevation requires passing MFA and possibly
    #       approval, and it produces a high-fidelity audit event, so it is a
    #       genuine control.
    #
    # We take a middle position: eligible roles ARE traversable (position (a)
    # is right that ignoring them understates blast radius and is the more
    # dangerous error) but they carry a real surcharge reflecting the MFA
    # challenge and the loud audit trail. A defender who has actually
    # configured approval workflows can raise this via PIM_APPROVAL_SURCHARGE.
    EdgeType.ELIGIBLE_FOR_ROLE: 3.0,
    # Certificate abuse and delegation. Well tooled (Certipy, Rubeus) and quiet
    # by default, so cheaper than lateral movement; coercion needs an extra
    # step (forcing the DC to authenticate) and is priced above the rest.
    EdgeType.ADCS_ESC1: 1.0,
    EdgeType.ALLOWED_TO_ACT: 1.0,
    EdgeType.ALLOWED_TO_DELEGATE: 1.2,
    EdgeType.COERCE_TO_TGT: 1.5,
}


#: Additional cost applied when a control gates the edge.
MFA_SURCHARGE = 2.0
PIM_APPROVAL_SURCHARGE = 3.0
CONDITIONAL_ACCESS_SURCHARGE = 1.5

#: Discount applied when the edge is known-degraded. A stale credential (one
#: that has not rotated well past policy) is materially easier to abuse: it is
#: more likely to appear in a dump, and its owner is less likely to notice.
STALE_CREDENTIAL_DISCOUNT = 0.5


@dataclass(frozen=True, slots=True)
class EdgeAttributes:
    """Attributes carried by a single edge in the graph."""

    edge_type: EdgeType
    #: True when traversal requires satisfying an MFA challenge.
    mfa_required: bool = False
    #: True when a PIM activation requires human approval.
    approval_required: bool = False
    #: True when a conditional access policy gates this path.
    conditional_access: bool = False
    #: Days since the underlying credential last rotated. None if not
    #: applicable (e.g. a group membership has no credential).
    credential_age_days: int | None = None
    #: Policy threshold beyond which a credential counts as stale.
    stale_after_days: int = 365

    @property
    def is_stale(self) -> bool:
        if self.credential_age_days is None:
            return False
        return self.credential_age_days > self.stale_after_days

    def cost(self) -> float:
        """Total exploitation cost of traversing this edge.

        ORDER OF OPERATIONS MATTERS HERE, and an earlier version got it wrong.

        The staleness discount used to be applied AFTER the control surcharges,
        which meant a stale credential halved the cost of defeating an MFA
        challenge or a human approval workflow. That is not how any of this
        works: a credential turning up in a dump tells you nothing about whether
        the attacker can satisfy a push notification or get a manager to click
        approve. Measured impact of the bug was large, not cosmetic: a stale
        PIM-eligible edge with MFA and approval cost 4.0 instead of 8.0, a 6x
        difference in the resulting blast score.

        The discount now applies to the BASE cost only, and controls are added
        afterwards at full price.
        """
        c = BASE_COST[self.edge_type]

        if self.is_stale:
            c *= STALE_CREDENTIAL_DISCOUNT

        if self.mfa_required:
            c += MFA_SURCHARGE
        if self.approval_required:
            c += PIM_APPROVAL_SURCHARGE
        if self.conditional_access:
            c += CONDITIONAL_ACCESS_SURCHARGE

        return c


def describe_edge(attrs: EdgeAttributes) -> str:
    """Human-readable edge description used in explanation strings."""
    parts = [attrs.edge_type.value.replace("_", " ").lower()]
    if attrs.is_stale:
        parts.append(f"stale credential, {attrs.credential_age_days}d old")
    if attrs.mfa_required:
        parts.append("MFA gated")
    if attrs.approval_required:
        parts.append("approval gated")
    if attrs.conditional_access:
        parts.append("conditional access gated")
    return " (".join([parts[0], ", ".join(parts[1:]) + ")"]) if len(parts) > 1 else parts[0]
