"""Alert representation.

Kept deliberately thin and vendor-neutral. Sentinel, Defender, and Splunk all
have richer native schemas; mapping them down to this common shape at ingest
means the scoring core never learns a vendor's field names, and swapping the
source later is an adapter change rather than a rewrite.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: str
    #: Graph node id of the entity this alert fired on. The join key between
    #: the alert stream and the identity graph, and in practice the single
    #: hardest part of a real deployment: SIEM alerts identify entities by UPN,
    #: SID, hostname, or IP inconsistently, and resolving those to one
    #: canonical node is a genuine engineering problem this project should be
    #: honest about rather than assume away.
    entity_id: str
    title: str
    #: Normalised detector severity in [0, 1].
    severity: float
    #: Threat intel confidence in [0, 1], from the IOC validation pipeline.
    ioc_confidence: float = 0.0
    timestamp: datetime | None = None
    technique: str | None = None
    tags: dict[str, str] = field(default_factory=dict)
    #: Incident the SIEM correlated this alert into, if any. Optional: BlastRadar
    #: does no correlation of its own. See scoring/fusion.py, incident_aware.
    incident_id: str | None = None

    def __post_init__(self) -> None:
        if not 0.0 <= self.severity <= 1.0:
            raise ValueError(f"severity out of range for {self.alert_id}: {self.severity}")
        if not 0.0 <= self.ioc_confidence <= 1.0:
            raise ValueError(
                f"ioc_confidence out of range for {self.alert_id}: {self.ioc_confidence}"
            )
