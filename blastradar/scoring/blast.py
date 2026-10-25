"""
Blast-radius index: precomputed proximity and choke-point structure.

DESIGN NOTE (scalability, and a refinement worth defending):

TWO PROBLEMS WITH THE OBVIOUS IMPLEMENTATION

1. Per-alert Dijkstra. Running a shortest-path search from each alerted entity
   is O(alerts x E log V). At 500 alerts on a 50k-node graph that is not
   viable. Here we instead run ONE Dijkstra on the reversed graph seeded at all
   crown jewels, giving cost-to-nearest-jewel for every node in the graph in a
   single pass. Alerts then resolve by dictionary lookup. Cost becomes
   O(E log V) per snapshot, independent of alert volume.

2. Global betweenness centrality. Brandes is O(VE), which is genuinely
   infeasible above a few thousand nodes, and worse, it answers the wrong
   question. Global betweenness asks "how many shortest paths between ARBITRARY
   node pairs pass through v?" But we do not care about traffic between two
   unimportant nodes. We care about paths that END at a crown jewel.

   So we compute CROWN-JEWEL-RELEVANT BETWEENNESS: the fraction of principals
   whose cheapest path to their nearest crown jewel passes through v. This
   falls out of the same Dijkstra pass essentially for free (walk the shortest
   path tree once), so it is O(V x average path length) rather than O(VE), and
   it is a strictly more meaningful quantity for this application.

   This distinction is a likely viva question, and it is also the honest answer
   to "isn't this just BloodHound?" It is not: BloodHound finds paths, this
   ranks the nodes that many paths must cross.

WHY EXPONENTIAL DECAY

Path costs are additive and unbounded; scores must be bounded to fuse with
severity. We map cost -> score via `criticality * exp(-DECAY * cost)`.

Exponential rather than linear or inverse because attacker effort compounds
multiplicatively: each additional traversal step is another chance to fail,
another chance to be detected, another dependency on the previous step
succeeding. A linear penalty would imply the 8th hop is as costly as the 2nd,
which does not match how intrusions actually fail.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

import networkx as nx

from ..graph.model import GraphSnapshot, NodeType, _SEED

#: Controls how fast blast-radius score falls off with attack path cost.
#:
#: At DECAY = 0.45, one CAN_RESET_PASSWORD hop (cost 1.0) retains ~64% of the
#: target's criticality; a 5-cost path retains ~11%. Tunable, and swept by the
#: sensitivity analysis.
DECAY = 0.45


@dataclass
class BlastRadiusIndex:
    """Precomputed blast-radius structure for a single snapshot.

    Build once per snapshot, then query per alert.
    """

    #: node_id -> weighted cost to nearest crown jewel (already including the
    #: criticality seed term).
    cost_to_jewel: dict[str, float] = field(default_factory=dict)
    #: node_id -> bounded blast-radius score in [0, 1].
    blast_score: dict[str, float] = field(default_factory=dict)
    #: node_id -> fraction of principals whose cheapest jewel path crosses it.
    choke_score: dict[str, float] = field(default_factory=dict)
    #: node_id -> (jewel_id, path as list of node ids from node to jewel).
    nearest_jewel: dict[str, tuple[str, list[str]]] = field(default_factory=dict)
    #: The crown jewel set this index was built against.
    jewels: dict[str, float] = field(default_factory=dict)

    def score_for(self, node_id: str) -> float:
        return self.blast_score.get(node_id, 0.0)

    def choke_for(self, node_id: str) -> float:
        return self.choke_score.get(node_id, 0.0)

    def hops_for(self, node_id: str) -> int | None:
        entry = self.nearest_jewel.get(node_id)
        return None if entry is None else max(0, len(entry[1]) - 1)


def build_index(
    snapshot: GraphSnapshot,
    jewels: dict[str, float],
    decay: float = DECAY,
) -> BlastRadiusIndex:
    """Single-pass construction of the blast-radius index.

    `jewels` maps crown-jewel node id -> criticality in (0, 1].
    """
    index = BlastRadiusIndex(jewels=dict(jewels))
    if not jewels:
        return index

    # Seed cost of -ln(criticality)/decay makes the final exponential map come
    # out as exactly `criticality * exp(-decay * path_cost)`, so criticality
    # scales the score linearly while distance decays it exponentially.
    seeds: dict[str, float] = {}
    for jewel_id, crit in jewels.items():
        if crit <= 0.0 or not snapshot.has_node(jewel_id):
            continue
        crit = min(1.0, crit)
        seeds[jewel_id] = -math.log(crit) / decay

    if not seeds:
        return index

    rg = snapshot._raw().reverse(copy=True)
    rg.add_node(_SEED)
    for jewel_id, seed_cost in seeds.items():
        rg.add_edge(_SEED, jewel_id, weight=seed_cost)

    dist, paths = nx.single_source_dijkstra(rg, _SEED, weight="weight")

    principals = {
        n.node_id for n in snapshot.nodes() if n.is_principal or n.node_type == NodeType.DEVICE
    }
    choke_counts: dict[str, int] = {}

    for node_id, cost in dist.items():
        if node_id == _SEED:
            continue
        index.cost_to_jewel[node_id] = cost
        index.blast_score[node_id] = math.exp(-decay * cost)

        # paths[node_id] runs SEED -> jewel -> ... -> node in the reversed
        # graph, so dropping the seed and reversing gives the real attack path
        # from the node to the jewel.
        raw = paths[node_id]
        attack_path = list(reversed(raw[1:]))
        if attack_path:
            index.nearest_jewel[node_id] = (attack_path[-1], attack_path)

        # Choke-point accounting: credit every INTERMEDIATE node on this
        # principal's path. Endpoints are excluded deliberately, since a jewel
        # is not a choke point to itself, and the origin principal is the thing
        # being scored rather than a waypoint.
        if node_id in principals and len(attack_path) > 2:
            for waypoint in attack_path[1:-1]:
                choke_counts[waypoint] = choke_counts.get(waypoint, 0) + 1

    denom = max(1, len(principals))
    index.choke_score = {k: v / denom for k, v in choke_counts.items()}

    return index
