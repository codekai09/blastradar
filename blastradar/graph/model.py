"""
Time-versioned identity/asset graph.

DESIGN NOTE (this is the architectural decision that makes Track 3 possible):

A naive implementation stores "the graph" as a single mutable object. That
works fine for static blast-radius scoring, and it makes the temporal research
question (does privilege-creep VELOCITY predict compromise better than static
proximity?) impossible to answer without a rewrite, because history was never
retained.

So the primitive here is a SNAPSHOT: an immutable graph at a point in time.
A GraphTimeline holds an ordered series of snapshots. Static scoring operates
on the latest snapshot and is completely unaware that a timeline exists.
Temporal scoring diffs snapshots. Neither has to know about the other.

The cost of this decision is memory: N snapshots of a 50k-node graph is not
free. Mitigation for later, when it matters, is storing deltas rather than
full copies. Deliberately not doing that yet: premature optimisation would
complicate the code before we have measured that it is a problem.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Iterable, Iterator

import networkx as nx

from .edges import EdgeAttributes


class NodeType(str, Enum):
    USER = "USER"
    SERVICE_ACCOUNT = "SERVICE_ACCOUNT"
    GROUP = "GROUP"
    ROLE = "ROLE"
    DEVICE = "DEVICE"
    RESOURCE = "RESOURCE"


@dataclass(frozen=True, slots=True)
class Node:
    """A principal or asset in the graph."""

    node_id: str
    node_type: NodeType
    label: str
    #: Analyst-assigned business criticality in [0, 1]. Used by the LabeledCriticality
    #: scorer (Track 1). Track 2 will infer this rather than read it, which is
    #: why nothing outside criticality/ is allowed to touch this field directly.
    declared_criticality: float = 0.0
    #: Free-form tags, e.g. {"tier": "0", "env": "prod", "data_class": "pii"}.
    tags: dict[str, str] = field(default_factory=dict)

    @property
    def is_principal(self) -> bool:
        return self.node_type in (
            NodeType.USER,
            NodeType.SERVICE_ACCOUNT,
            NodeType.GROUP,
            NodeType.ROLE,
        )


class GraphSnapshot:
    """An immutable view of the identity/asset graph at one instant.

    Wraps a networkx.DiGraph rather than exposing it, so the storage backend
    can later become Neo4j without touching any scoring code. Everything the
    scoring layer needs is expressed as a method here.
    """

    __slots__ = ("_g", "timestamp", "_nodes")

    def __init__(self, timestamp: datetime) -> None:
        self._g = nx.DiGraph()
        self.timestamp = timestamp
        self._nodes: dict[str, Node] = {}

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    def add_node(self, node: Node) -> None:
        self._nodes[node.node_id] = node
        self._g.add_node(node.node_id)

    def add_edge(self, src: str, dst: str, attrs: EdgeAttributes) -> None:
        if src not in self._nodes or dst not in self._nodes:
            raise KeyError(f"edge {src}->{dst} references an unknown node")
        # Parallel edges of different types can exist between the same pair
        # (e.g. ADMIN_TO and CAN_RDP). DiGraph cannot hold both, so we keep
        # the cheapest, which is the one an attacker would actually use.
        existing = self._g.get_edge_data(src, dst)
        if existing is not None and existing["attrs"].cost() <= attrs.cost():
            return
        self._g.add_edge(src, dst, attrs=attrs, weight=attrs.cost())

    # ------------------------------------------------------------------
    # Access
    # ------------------------------------------------------------------

    def node(self, node_id: str) -> Node:
        return self._nodes[node_id]

    def has_node(self, node_id: str) -> bool:
        return node_id in self._nodes

    def nodes(self) -> Iterator[Node]:
        return iter(self._nodes.values())

    def node_ids(self) -> Iterable[str]:
        return self._nodes.keys()

    def edge_attrs(self, src: str, dst: str) -> EdgeAttributes:
        return self._g[src][dst]["attrs"]

    def out_edges(self, node_id: str) -> Iterator[tuple[str, EdgeAttributes]]:
        for _, dst, data in self._g.out_edges(node_id, data=True):
            yield dst, data["attrs"]

    def nodes_of_type(self, node_type: NodeType) -> Iterator[Node]:
        return (n for n in self._nodes.values() if n.node_type == node_type)

    @property
    def n_nodes(self) -> int:
        return self._g.number_of_nodes()

    @property
    def n_edges(self) -> int:
        return self._g.number_of_edges()

    # ------------------------------------------------------------------
    # Traversal primitives used by the scoring layer
    # ------------------------------------------------------------------

    # NOTE: `reverse_cost_from` and `cheapest_path` used to live here. Both were
    # removed after an audit found them unreferenced: `build_index` in
    # scoring/blast.py performs the same seeded reverse Dijkstra, and having two
    # implementations of the project's core traversal was a correctness risk with
    # no upside. `_cost_cache` went the same way: it was invalidated in two
    # places and read in none.

    def _raw(self) -> nx.DiGraph:
        """Escape hatch for centrality computations. Not for scoring use."""
        return self._g


#: Virtual source injected for the single-pass multi-target Dijkstra. networkx's
#: own multi_source_dijkstra treats every source as cost 0, which would discard
#: our criticality weighting, hence the virtual seed with weighted out-edges.
_SEED = "__blastradar_virtual_seed__"


class GraphTimeline:
    """An ordered series of snapshots, enabling Track 3 (temporal analysis).

    Static scoring should call `.latest()` and ignore everything else.
    """

    def __init__(self) -> None:
        self._snapshots: list[GraphSnapshot] = []

    def append(self, snapshot: GraphSnapshot) -> None:
        if self._snapshots and snapshot.timestamp <= self._snapshots[-1].timestamp:
            raise ValueError("snapshots must be appended in increasing time order")
        self._snapshots.append(snapshot)

    def latest(self) -> GraphSnapshot:
        if not self._snapshots:
            raise ValueError("timeline is empty")
        return self._snapshots[-1]

    def at(self, when: datetime) -> GraphSnapshot:
        """Most recent snapshot at or before `when`.

        Note the deliberate choice: we never interpolate. Scoring an alert
        against a graph state that never actually existed would be a
        correctness bug that is very hard to notice.
        """
        candidates = [s for s in self._snapshots if s.timestamp <= when]
        if not candidates:
            raise ValueError(f"no snapshot at or before {when.isoformat()}")
        return candidates[-1]

    def window(self, span: timedelta) -> list[GraphSnapshot]:
        if not self._snapshots:
            return []
        cutoff = self._snapshots[-1].timestamp - span
        return [s for s in self._snapshots if s.timestamp >= cutoff]

    def __len__(self) -> int:
        return len(self._snapshots)

    def __iter__(self) -> Iterator[GraphSnapshot]:
        return iter(self._snapshots)
