"""
Import a SharpHound (BloodHound CE, JSON format v5/v6) collection as a
GraphSnapshot.

DESIGN NOTE (what this adapter is for, and what it is not):

Every BlastRadar result was measured on synthetic orgs, and the generator is
part of the experimental apparatus (HANDOFF section 11). This adapter is the
first contact with a graph BlastRadar did not build: it lets the same scoring
code run on real collector output. It is deliberately an ADAPTER. Nothing under
scoring/ or criticality/ knows the data came from BloodHound, which is the
"adapter change, not rewrite" claim from HANDOFF section 7 made concrete.

Direction convention, same as the rest of the codebase: an edge src -> dst
means "controlling src gives an attacker dst". BloodHound uses the same
convention, so ACE edges run PrincipalSID -> object, sessions run computer ->
user (compromise the host, harvest the logged-on credential).

WHAT IS IMPORTED
  users, groups, computers, domains; group membership (explicit, primary
  group, and the implicit Everyone / Authenticated Users / Domain Users
  memberships BloodHound itself adds after ingest); ACL abuse edges; sessions;
  local Administrators / Remote Desktop Users / Remote Management Users;
  DCSync rights.

  ADCS ESC1 (all five conditions, see _adcs_esc1), unconstrained delegation
  on non-DC hosts (coercion to a DC TGT), constrained delegation targets, and
  configured RBCD (AllowedToAct).

WHAT IS NOT (reported in ImportReport.skipped, never dropped silently)
  GPO and OU control paths (GPLink, inherited-ACE application), ADCS ESC2-ESC16,
  trusts, and SID history. Each of these is a
  real attack path, so a BlastRadar score on imported data is a LOWER BOUND on
  blast radius, not an estimate of it.

CROWN JEWELS ARE NOT HAND-LABELLED. They are the well-known Tier Zero objects
identified by SID alone: each domain object, Domain Admins (-512), Schema
Admins (-518), Enterprise Admins (-519), Domain Controllers (-516), builtin
Administrators (S-1-5-32-544), and every computer SharpHound marks IsDC. That
choice is external to this project, which is the point: nobody here picked
which nodes the method should find.
"""

from __future__ import annotations

import io
import json
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ..graph.edges import EdgeAttributes, EdgeType
from ..graph.model import GraphSnapshot, Node, NodeType

TIER_ZERO_RIDS = {"512": "Domain Admins", "516": "Domain Controllers",
                  "518": "Schema Admins", "519": "Enterprise Admins"}
LOCAL_GROUP_EDGE = {"544": EdgeType.ADMIN_TO, "555": EdgeType.CAN_RDP,
                    "580": EdgeType.CAN_PSREMOTE}

#: BloodHound right -> BlastRadar edge type. Rights whose meaning depends on
#: the target object type are resolved in _ace_edge_type.
ACE_MAP = {
    "GenericAll": EdgeType.GENERIC_ALL,
    "Owns": EdgeType.OWNS,
    "WriteOwner": EdgeType.WRITE_DACL,      # take ownership, then rewrite the DACL
    "WriteDacl": EdgeType.WRITE_DACL,
    "GenericWrite": EdgeType.GENERIC_WRITE,
    "AddKeyCredentialLink": EdgeType.GENERIC_WRITE,   # shadow credentials
    "WriteAccountRestrictions": EdgeType.GENERIC_WRITE,
    "AddAllowedToAct": EdgeType.GENERIC_WRITE,        # RBCD write
    "ForceChangePassword": EdgeType.CAN_RESET_PASSWORD,
    "AddMember": EdgeType.ADD_MEMBER,
    "AddSelf": EdgeType.ADD_MEMBER,
    "ReadLAPSPassword": EdgeType.CAN_READ_SECRET,
    "ReadGMSAPassword": EdgeType.CAN_READ_GMSA_PASSWORD,
}


@dataclass
class ImportReport:
    files: int = 0
    nodes: Counter = field(default_factory=Counter)
    edges: Counter = field(default_factory=Counter)
    jewels: dict[str, str] = field(default_factory=dict)
    unresolved: Counter = field(default_factory=Counter)
    skipped: Counter = field(default_factory=Counter)
    domains: list[str] = field(default_factory=list)

    def summary(self) -> str:
        lines = [
            f"files read        : {self.files}",
            f"domains           : {', '.join(self.domains)}",
            "nodes             : " + ", ".join(f"{k} {v}" for k, v in sorted(self.nodes.items())),
            "edges             : " + ", ".join(f"{k} {v}" for k, v in self.edges.most_common()),
            f"tier-zero jewels  : {len(self.jewels)}",
            f"unresolved refs   : {sum(self.unresolved.values())} "
            f"({', '.join(f'{k} {v}' for k, v in self.unresolved.most_common(4)) or 'none'})",
            "not imported      : " + (", ".join(f"{k} {v}" for k, v in self.skipped.most_common())
                                      or "none"),
        ]
        return "\n".join(lines)


def _read_collection(path: str | Path) -> dict[str, list[dict]]:
    """Gather objects by meta.type from a SharpHound zip or a directory of JSON."""
    path = Path(path)
    blobs: list[bytes] = []
    if path.is_dir():
        blobs = [p.read_bytes() for p in sorted(path.glob("*.json"))]
    else:
        with zipfile.ZipFile(path) as zf:
            for name in sorted(zf.namelist()):
                if name.lower().endswith(".json"):
                    blobs.append(zf.read(name))
    by_type: dict[str, list[dict]] = defaultdict(list)
    for b in blobs:
        doc = json.load(io.TextIOWrapper(io.BytesIO(b), encoding="utf-8-sig"))
        meta = doc.get("meta", {})
        kind = meta.get("type")
        data = doc.get("data", doc.get(kind, []))
        by_type[kind].extend(data)
    by_type["__files__"] = [{}] * len(blobs)
    return by_type


def _rid(sid: str) -> str:
    return sid.rsplit("-", 1)[-1]


def _label(o: dict) -> str:
    return (o.get("Properties") or {}).get("name") or o["ObjectIdentifier"]


def load_bloodhound(path: str | Path) -> tuple[GraphSnapshot, ImportReport]:
    col = _read_collection(path)
    rep = ImportReport(files=len(col.pop("__files__", [])))
    stamp = datetime.now(timezone.utc).replace(tzinfo=None)
    g = GraphSnapshot(stamp)
    kind_of: dict[str, str] = {}

    def add(o: dict, ntype: NodeType, kind: str, crit: float = 0.0, **tags):
        oid = o["ObjectIdentifier"]
        props = o.get("Properties") or {}
        tags = {k: str(v) for k, v in tags.items()}
        tags["domain"] = str(props.get("domain", ""))
        # Name forms SIEMs use for the same object; read by ingest/resolve.py.
        for key, prop in (("sam", "samaccountname"), ("upn", "userprincipalname"),
                          ("email", "email"), ("dn", "distinguishedname"),
                          ("dns", "dnshostname")):
            if props.get(prop):
                tags[key] = str(props[prop])
        if props.get("enabled") is False:
            tags["disabled"] = "true"
        g.add_node(Node(oid, ntype, _label(o), declared_criticality=crit, tags=tags))
        kind_of[oid] = kind
        rep.nodes[kind] += 1

    for d in col.get("domains", []):
        add(d, NodeType.RESOURCE, "domain", 1.0, tier="0")
        rep.jewels[d["ObjectIdentifier"]] = _label(d)
        rep.domains.append(_label(d))
    for o in col.get("groups", []):
        oid = o["ObjectIdentifier"]
        t0 = _rid(oid) in TIER_ZERO_RIDS or oid.endswith("S-1-5-32-544")
        add(o, NodeType.GROUP, "group", 1.0 if t0 else 0.0, **({"tier": "0"} if t0 else {}))
        if t0:
            rep.jewels[oid] = _label(o)
    for o in col.get("users", []):
        props = o.get("Properties") or {}
        svc = bool(props.get("hasspn")) and _rid(o["ObjectIdentifier"]) != "502"
        add(o, NodeType.SERVICE_ACCOUNT if svc else NodeType.USER, "user")
    for o in col.get("computers", []):
        dc = bool(o.get("IsDC"))
        add(o, NodeType.DEVICE, "computer", 1.0 if dc else 0.0, **({"tier": "0"} if dc else {}))
        if dc:
            rep.jewels[o["ObjectIdentifier"]] = _label(o)
    for kind in ("gpos", "ous", "containers", "rootcas", "aiacas", "issuancepolicies"):
        if col.get(kind):
            rep.skipped[f"{kind} objects"] += len(col[kind])

    def edge(src: str, dst: str, et: EdgeType, why: str):
        if src not in kind_of or dst not in kind_of:
            rep.unresolved[why] += 1
            return
        if src == dst:
            return
        g.add_edge(src, dst, EdgeAttributes(et))
        rep.edges[et.value] += 1

    def ace_edge_type(right: str, target_kind: str) -> EdgeType | None:
        if right in ACE_MAP:
            return ACE_MAP[right]
        if right == "AllExtendedRights":
            return {"user": EdgeType.CAN_RESET_PASSWORD, "computer": EdgeType.CAN_READ_SECRET,
                    "domain": EdgeType.GENERIC_ALL}.get(target_kind)
        return None

    # Group membership: explicit, then primary group.
    for o in col.get("groups", []):
        for m in o.get("Members", []) or []:
            edge(m["ObjectIdentifier"], o["ObjectIdentifier"], EdgeType.MEMBER_OF, "member")
    for kind in ("users", "computers"):
        for o in col.get(kind, []):
            pg = o.get("PrimaryGroupSID")
            if pg:
                edge(o["ObjectIdentifier"], pg, EdgeType.MEMBER_OF, "primary group")

    # Implicit memberships BloodHound adds after ingest. Without these, every
    # ACE granted to Authenticated Users or Everyone, among the most common
    # real-world misconfigurations, would reach nobody.
    groups_by_domain: dict[str, dict[str, str]] = defaultdict(dict)
    for o in col.get("groups", []):
        dom = (o.get("Properties") or {}).get("domain", "")
        for suffix in ("S-1-5-11", "S-1-1-0"):
            if o["ObjectIdentifier"].endswith("-" + suffix):
                groups_by_domain[dom][suffix] = o["ObjectIdentifier"]
    for kind in ("users", "computers"):
        for o in col.get(kind, []):
            dom = (o.get("Properties") or {}).get("domain", "")
            for gid in groups_by_domain.get(dom, {}).values():
                edge(o["ObjectIdentifier"], gid, EdgeType.MEMBER_OF, "implicit")

    # ACL abuse edges. DCSync needs BOTH GetChanges and GetChangesAll.
    for kind in ("users", "groups", "computers", "domains"):
        for o in col.get(kind, []):
            target = o["ObjectIdentifier"]
            tkind = kind_of.get(target, "")
            changes: dict[str, set[str]] = defaultdict(set)
            for a in o.get("Aces", []) or []:
                right, who = a.get("RightName", ""), a.get("PrincipalSID", "")
                if right in ("GetChanges", "GetChangesAll"):
                    changes[who].add(right)
                    continue
                et = ace_edge_type(right, tkind)
                if et is None:
                    rep.skipped[f"ACE {right}"] += 1
                    continue
                edge(who, target, et, "ace principal")
            for who, rs in changes.items():
                if rs == {"GetChanges", "GetChangesAll"}:
                    edge(who, target, EdgeType.GENERIC_ALL, "dcsync principal")
                    rep.edges["(of which DCSync)"] += 1

    # Sessions and local groups on computers.
    for o in col.get("computers", []):
        cid = o["ObjectIdentifier"]
        for key in ("Sessions", "PrivilegedSessions", "RegistrySessions"):
            for s in (o.get(key) or {}).get("Results", []) or []:
                edge(cid, s["UserSID"], EdgeType.HAS_SESSION_ON, "session user")
        for lg in o.get("LocalGroups", []) or []:
            et = LOCAL_GROUP_EDGE.get(_rid(lg.get("ObjectIdentifier", "")))
            if et is None:
                continue
            for m in lg.get("Results", []) or []:
                edge(m["ObjectIdentifier"], cid, et, "local group member")
    _delegation(col, kind_of, edge, rep)
    _adcs_esc1(col, g, kind_of, edge, rep)
    for d in col.get("domains", []):
        if d.get("Trusts"):
            rep.skipped["domain trusts"] += len(d["Trusts"])
        if d.get("Links"):
            rep.skipped["GPO links"] += len(d["Links"])
    return g, rep


def _delegation(col, kind_of, edge, rep) -> None:
    domain_of = {}
    for d in col.get("domains", []):
        domain_of[(d.get("Properties") or {}).get("name", "").upper()] = d["ObjectIdentifier"]
    for kind in ("users", "computers"):
        for o in col.get(kind, []):
            oid = o["ObjectIdentifier"]
            props = o.get("Properties") or {}
            # DCs are Tier Zero already; coercion matters for every OTHER host.
            if props.get("unconstraineddelegation") and not o.get("IsDC"):
                dom = domain_of.get(str(props.get("domain", "")).upper())
                if dom:
                    edge(oid, dom, EdgeType.COERCE_TO_TGT, "unconstrained delegation")
            for t in o.get("AllowedToDelegate", []) or []:
                tid = t.get("ObjectIdentifier") if isinstance(t, dict) else t
                edge(oid, tid, EdgeType.ALLOWED_TO_DELEGATE, "delegation target")
    for o in col.get("computers", []):
        for a in o.get("AllowedToAct", []) or []:
            edge(a["ObjectIdentifier"], o["ObjectIdentifier"], EdgeType.ALLOWED_TO_ACT, "rbcd principal")


def _adcs_esc1(col, g, kind_of, edge, rep) -> None:
    """ESC1: all five conditions, checked, not assumed.

    1. template: enrollee supplies subject, authentication EKU enabled, no
       manager approval, no authorised signatures required;
    2. template published on an enterprise CA (EnabledCertTemplates);
    3. that CA's certificate is in its domain's NTAuth store;
    4. principal holds Enroll (or GenericAll / AllExtendedRights) on the template,
    5. and Enroll on the CA, each directly or through any group it is in.
    Grants: one principal -> domain edge per qualifying user or computer.
    """
    enroll_rights = {"Enroll", "GenericAll", "AllExtendedRights"}
    templates = {}
    for t in col.get("certtemplates", []):
        p = t.get("Properties") or {}
        if (p.get("enrolleesuppliessubject") and p.get("authenticationenabled")
                and not p.get("requiresmanagerapproval") and not p.get("authorizedsignatures")):
            templates[t["ObjectIdentifier"]] = {a["PrincipalSID"] for a in t.get("Aces", []) or []
                                                if a.get("RightName") in enroll_rights}
    trusted = defaultdict(set)
    for s in col.get("ntauthstores", []):
        p = s.get("Properties") or {}
        trusted[str(p.get("domainsid") or s.get("DomainSID"))] |= {x.upper() for x in p.get("certthumbprints", []) or []}
    if not templates:
        return
    # Group closure over MEMBER_OF, once.
    member_of = defaultdict(set)
    for n in kind_of:
        for dst, attrs in g.out_edges(n):
            if attrs.edge_type == EdgeType.MEMBER_OF:
                member_of[n].add(dst)
    def closure(n):
        seen, stack = {n}, [n]
        while stack:
            for m in member_of[stack.pop()]:
                if m not in seen:
                    seen.add(m); stack.append(m)
        return seen
    principals = [n for n, k in kind_of.items() if k in ("user", "computer")]
    closures = {n: closure(n) for n in principals}
    granted = 0
    for ca in col.get("enterprisecas", []):
        p = ca.get("Properties") or {}
        dom = p.get("domainsid")
        if not dom or str(p.get("certthumbprint", "")).upper() not in trusted.get(dom, set()):
            rep.skipped["CA not in NTAuth store"] += 1
            continue
        sec = ((ca.get("CARegistryData") or {}).get("CASecurity") or {}).get("Data") or ca.get("Aces") or []
        ca_enroll = {a["PrincipalSID"] for a in sec if a.get("RightName") in enroll_rights}
        for ref in ca.get("EnabledCertTemplates", []) or []:
            t_enroll = templates.get(ref.get("ObjectIdentifier"))
            if t_enroll is None:
                continue
            for n in principals:
                c = closures[n]
                if c & t_enroll and c & ca_enroll:
                    edge(n, dom, EdgeType.ADCS_ESC1, "esc1 principal")
                    granted += 1
    rep.edges["(ESC1 grant checks, before dedup)"] += granted
