"""
Shared reachability primitives.

DESIGN NOTE (this module exists because an audit found the same BFS written
five times, and three incompatible definitions of "principal"):

Reachability-fraction computation was independently implemented in
`criticality/adjusted.py`, `eval/mechanism.py`, `verify_mechanism.py`, and twice
inside `criticality/inferred.py`. Two of those were byte-identical. That is a
maintenance problem, but the worse problem was the second half of the finding:

    blast.py           counted principals as USER, SERVICE_ACCOUNT, GROUP,
                       ROLE and DEVICE  -> 425 nodes
    inferred/adjusted  counted USER and SERVICE_ACCOUNT                -> 225
    scenarios.py       counted USER, DEVICE and SERVICE_ACCOUNT        -> 409

All three fed the same fused score. `ExclusivityAdjusted` computed a
"fraction of principals" discount over 225 principals and applied it to a
criticality whose choke-point term was normalised over 425, so two numbers
presented to an analyst in the same explanation string referred to different
populations. Nothing crashed; the numbers were simply not comparable.

One definition lives here now. PRINCIPAL means an identity that can act and be
compromised: a human user or a service account. Groups and roles are containers
for privilege rather than actors, and devices are assets that hold sessions.
That is a defensible line and, more importantly, it is now drawn once.
"""

from __future__ import annotations

from collections import deque

from .model import GraphSnapshot, NodeType

#: Node types that count as acting identities.
PRINCIPAL_TYPES = (NodeType.USER, NodeType.SERVICE_ACCOUNT)

#: Node types that can originate an attack path. Wider than PRINCIPAL_TYPES
#: because a compromised device is a real starting point, but deliberately
#: distinct so the two are never silently conflated again.
ACTOR_TYPES = (NodeType.USER, NodeType.SERVICE_ACCOUNT, NodeType.DEVICE)


def principals(snapshot: GraphSnapshot) -> list[str]:
    """Acting identities, in deterministic order."""
    return [n.node_id for n in snapshot.nodes() if n.node_type in PRINCIPAL_TYPES]


def actors(snapshot: GraphSnapshot) -> list[str]:
    return [n.node_id for n in snapshot.nodes() if n.node_type in ACTOR_TYPES]


def forward_closure(snapshot: GraphSnapshot, source: str) -> set[str]:
    """Every node reachable from `source`, excluding `source` itself."""
    seen: set[str] = set()
    q = deque([source])
    while q:
        cur = q.popleft()
        for dst, _ in snapshot.out_edges(cur):
            if dst not in seen:
                seen.add(dst)
                q.append(dst)
    return seen


def reach_fractions(
    snapshot: GraphSnapshot, targets: set[str]
) -> dict[str, float]:
    """Fraction of principals that can reach each target.

    One forward BFS per principal, accumulating hits for all targets at once:
    O(P x E) for the whole target set rather than O(P x E x T).
    """
    ps = principals(snapshot)
    if not ps:
        return {t: 0.0 for t in targets}

    hits = {t: 0 for t in targets}
    for p in ps:
        seen = forward_closure(snapshot, p)
        for t in targets & seen:
            hits[t] += 1
    return {t: hits[t] / len(ps) for t in targets}


def reach_counts(snapshot: GraphSnapshot) -> tuple[dict[str, int], dict[str, float]]:
    """For every node: how many principals reach it, and their mean reach breadth.

    Returned together because both fall out of the same single pass, and
    computing them separately was one of the duplicated BFS loops.
    """
    ps = principals(snapshot)
    if not ps:
        return {}, {}

    closures = {p: forward_closure(snapshot, p) for p in ps}
    max_reach = max((len(s) for s in closures.values()), default=1) or 1

    count: dict[str, int] = {}
    priv_sum: dict[str, float] = {}
    for p, seen in closures.items():
        breadth = len(seen) / max_reach
        for node_id in seen:
            count[node_id] = count.get(node_id, 0) + 1
            priv_sum[node_id] = priv_sum.get(node_id, 0.0) + breadth

    mean_breadth = {k: priv_sum[k] / count[k] for k in count if count[k] > 0}
    return count, mean_breadth


def inbound_index(snapshot: GraphSnapshot) -> dict[str, list]:
    """Map each node to the list of EdgeAttributes on its inbound edges.

    Built in one O(V+E) pass. `InferredCriticality._protection` previously
    rebuilt this by scanning every node's out-edges once per node, which is
    O(V x E): measured at 8.5 seconds for a 1673-node graph and rising
    quadratically, against 0.01 seconds for the rest of the scorer combined.
    """
    inbound: dict[str, list] = {}
    for node in snapshot.nodes():
        for dst, attrs in snapshot.out_edges(node.node_id):
            inbound.setdefault(dst, []).append(attrs)
    return inbound
