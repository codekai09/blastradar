"""
Entity resolution: map the names SIEM alerts use onto graph nodes.

DESIGN NOTE (HANDOFF limitation "entity resolution is sidestepped"):

The same account appears as a SID in one log, alice@corp.local in another,
CORP\\alice in a third and plain "alice" in a fourth. A host appears as
WS01, ws01.corp.local, WS01$ or an IP address. BlastRadar scores the graph
node, so every alert must first be mapped to one, and a WRONG mapping is worse
than none: it scores a different person's blast radius and explains it
confidently. So the resolver:

  * tries forms from most to least specific (SID, UPN/email, full name,
    DOMAIN\\name, distinguished name, then bare names);
  * returns AMBIGUOUS, never a guess, when a bare name matches objects in more
    than one domain (unless the caller supplies a default domain);
  * returns UNRESOLVED with a reason for forms the graph cannot answer (IP
    addresses need DHCP/DNS logs, which a SharpHound collection does not hold);
  * reports coverage per method, so a deployment can see how much of its alert
    stream it is actually scoring.

NetBIOS domain names are not in every SharpHound collection. By default the
first DNS label is assumed (PHANTOM.CORP -> PHANTOM), which is the Windows
default but not guaranteed; pass `netbios={"PHANTOM.CORP": "PHNTM"}` to override.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace

from ..alerts.schema import Alert
from ..graph.model import GraphSnapshot, NodeType


@dataclass(frozen=True, slots=True)
class Resolution:
    node_id: str | None
    method: str            # sid, upn/email, name, netbios, dn, bare, ambiguous, unresolved
    candidates: tuple[str, ...] = ()
    reason: str = ""


@dataclass
class ResolutionReport:
    methods: Counter = field(default_factory=Counter)
    unresolved: list[tuple[str, str]] = field(default_factory=list)
    ambiguous: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)

    @property
    def coverage(self) -> float:
        total = sum(self.methods.values())
        bad = self.methods["unresolved"] + self.methods["ambiguous"]
        return (total - bad) / total if total else 0.0

    def summary(self) -> str:
        return (f"resolved {self.coverage * 100:.1f}% of {sum(self.methods.values())} alerts; "
                + ", ".join(f"{k} {v}" for k, v in self.methods.most_common()))


class EntityResolver:
    def __init__(self, snapshot: GraphSnapshot, netbios: dict[str, str] | None = None) -> None:
        self.g = snapshot
        self.netbios = {k.upper(): v.upper() for k, v in (netbios or {}).items()}
        self.exact: dict[str, set[str]] = defaultdict(set)   # unambiguous-by-construction forms
        self.bare: dict[str, set[str]] = defaultdict(set)    # names that may collide across domains
        for n in snapshot.nodes():
            t = n.tags
            dom = t.get("domain", "").upper()
            nb = self._nb(dom)
            self.exact[n.node_id.upper()].add(n.node_id)
            # A label with no domain part ("ADMINISTRATOR") can collide across
            # domains, so it is a BARE name. Treating it as exact mapped plain
            # "administrator" to one of three domains' accounts during testing.
            if "@" in n.label or "." in n.label:
                self.exact[n.label.lower()].add(n.node_id)
            else:
                self.bare[n.label.lower()].add(n.node_id)
            for k in ("upn", "email", "dn", "dns"):
                if t.get(k):
                    self.exact[t[k].lower()].add(n.node_id)
            sam = t.get("sam", "")
            if n.node_type == NodeType.DEVICE:
                host = n.label.split(".")[0].lower()
                for form in {host, sam.lower().rstrip("$"), sam.lower()} - {""}:
                    self.bare[form].add(n.node_id)
                    if nb:
                        self.exact[f"{nb.lower()}\\{form}"].add(n.node_id)
            elif sam:
                self.bare[sam.lower()].add(n.node_id)
                if nb:
                    self.exact[f"{nb.lower()}\\{sam.lower()}"].add(n.node_id)
                if dom:
                    self.exact[f"{sam.lower()}@{dom.lower()}"].add(n.node_id)

    def _nb(self, dns_domain: str) -> str:
        if not dns_domain:
            return ""
        return self.netbios.get(dns_domain, dns_domain.split(".")[0])

    def resolve(self, raw: str, default_domain: str | None = None) -> Resolution:
        s = raw.strip()
        if not s:
            return Resolution(None, "unresolved", reason="empty entity")
        try:
            ipaddress.ip_address(s)
            return Resolution(None, "unresolved",
                              reason="IP address: needs DHCP/DNS logs to map to a host")
        except ValueError:
            pass
        key = s.upper() if s.upper().startswith("S-1-") or "-S-1-" in s.upper() else s.lower()
        hit = self.exact.get(key) or self.exact.get(s.lower())
        if hit:
            if len(hit) == 1:
                method = ("sid" if "S-1-" in s.upper() else "netbios" if "\\" in s
                          else "dn" if s.lower().startswith(("cn=", "ou=")) else
                          "upn/email" if "@" in s else "name")
                return Resolution(next(iter(hit)), method)
            return Resolution(None, "ambiguous", tuple(sorted(hit)))
        hit = self.bare.get(s.lower().rstrip("$")) or self.bare.get(s.lower())
        if hit:
            if len(hit) == 1:
                return Resolution(next(iter(hit)), "bare")
            if default_domain:
                inside = {h for h in hit
                          if self.g.node(h).tags.get("domain", "").upper() == default_domain.upper()}
                if len(inside) == 1:
                    return Resolution(next(iter(inside)), "bare+default-domain")
            return Resolution(None, "ambiguous", tuple(sorted(hit)))
        return Resolution(None, "unresolved", reason="no object with this name in the graph")

    def resolve_alerts(self, alerts: list[Alert], default_domain: str | None = None
                       ) -> tuple[list[Alert], ResolutionReport]:
        rep = ResolutionReport()
        out = []
        for a in alerts:
            r = self.resolve(a.entity_id, default_domain)
            rep.methods[r.method] += 1
            if r.node_id is None:
                if r.method == "ambiguous":
                    rep.ambiguous.append((a.entity_id, r.candidates))
                else:
                    rep.unresolved.append((a.entity_id, r.reason))
                out.append(a)  # left as-is; rank_alerts reports it as UNRESOLVED
            else:
                tags = dict(a.tags)
                tags["entity_raw"] = a.entity_id
                tags["resolved_by"] = r.method
                out.append(replace(a, entity_id=r.node_id, tags=tags))
        return out, rep
