"""Unified Identity, Kubernetes RBAC & Multi-Cloud IAM Graph (Milestone 0.9.0 — D1/D2/D3/D5).

Ingests Active Directory / BloodHound JSON exports, Entra ID / Okta / Kubernetes RBAC,
and AWS / Azure / GCP IAM policy documents into a single normalized identity graph
to identify privilege-escalation paths and high-risk identity misconfigurations.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

_PRIV_EDGES = {
    "MemberOf",
    "AdminTo",
    "GenericAll",
    "WriteDacl",
    "WriteOwner",
    "ForceChangePassword",
    "AddMember",
    "AssumeRole",
    "PassRole",
    "K8sBind",
    "CanReadSecret",
    "Impersonate",
}


@dataclass
class IdentityNode:
    id: str
    kind: str  # user | group | computer | role | k8s_sa | cloud_principal | resource | secret
    provider: str = "generic"  # ad | k8s | aws | azure | gcp | okta | entra
    high_value: bool = False
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class IdentityEdge:
    src: str
    dst: str
    relation: str
    verified: bool = True
    meta: dict[str, Any] = field(default_factory=dict)


class IdentityGraph:
    """Normalized directed graph across AD, K8s RBAC, IdP, and multi-cloud IAM."""

    def __init__(self) -> None:
        self.nodes: dict[str, IdentityNode] = {}
        self.edges: list[IdentityEdge] = []
        self.findings: list[dict[str, Any]] = []

    def add_node(
        self,
        node_id: str,
        kind: str,
        *,
        provider: str = "generic",
        high_value: bool = False,
        meta: dict[str, Any] | None = None,
    ) -> None:
        existing = self.nodes.get(node_id)
        if existing:
            existing.high_value = existing.high_value or high_value
            if meta:
                existing.meta.update(meta)
            return
        self.nodes[node_id] = IdentityNode(
            id=node_id, kind=kind, provider=provider, high_value=high_value, meta=dict(meta or {})
        )

    def add_edge(
        self,
        src: str,
        dst: str,
        relation: str,
        *,
        verified: bool = True,
        meta: dict[str, Any] | None = None,
    ) -> None:
        self.edges.append(IdentityEdge(src=src, dst=dst, relation=relation, verified=verified, meta=dict(meta or {})))

    # ── D1: Active Directory / BloodHound JSON ingest ──
    def ingest_bloodhound(self, data: dict[str, Any]) -> dict[str, Any]:
        """Ingest simplified or BloodHound-style AD users, groups, computers, and ACL edges."""
        added_nodes = 0
        for u in data.get("users") or []:
            uid = str(u.get("name") or u.get("ObjectIdentifier") or "").strip()
            if not uid:
                continue
            props = u.get("Properties") if isinstance(u.get("Properties"), dict) else u
            hv = bool(props.get("highvalue") or props.get("admincount"))
            self.add_node(uid, "user", provider="ad", high_value=hv, meta=props)
            added_nodes += 1
            if props.get("hasspn") and props.get("enabled", True):
                self.findings.append({
                    "id": "ad_kerberoastable_account",
                    "principal": uid,
                    "severity": "HIGH",
                    "detail": f"Enabled AD account '{uid}' has a Service Principal Name (Kerberoasting exposure).",
                })
            if props.get("dontreqpreauth") and props.get("enabled", True):
                self.findings.append({
                    "id": "ad_asrep_roastable_account",
                    "principal": uid,
                    "severity": "HIGH",
                    "detail": f"Enabled AD account '{uid}' does not require Kerberos pre-authentication (AS-REP exposure).",
                })
            if props.get("unconstraineddelegation"):
                self.findings.append({
                    "id": "ad_unconstrained_delegation",
                    "principal": uid,
                    "severity": "CRITICAL",
                    "detail": f"AD principal '{uid}' has unconstrained Kerberos delegation enabled.",
                })

        for g in data.get("groups") or []:
            gid = str(g.get("name") or g.get("ObjectIdentifier") or "").strip()
            if not gid:
                continue
            props = g.get("Properties") if isinstance(g.get("Properties"), dict) else g
            hv = bool(props.get("highvalue") or any(k in gid.upper() for k in ("DOMAIN ADMINS", "ENTERPRISE ADMINS", "ADMINISTRATORS")))
            self.add_node(gid, "group", provider="ad", high_value=hv, meta=props)
            added_nodes += 1

        for c in data.get("computers") or []:
            cid = str(c.get("name") or c.get("ObjectIdentifier") or "").strip()
            if not cid:
                continue
            props = c.get("Properties") if isinstance(c.get("Properties"), dict) else c
            hv = bool(props.get("highvalue") or props.get("isdc"))
            self.add_node(cid, "computer", provider="ad", high_value=hv, meta=props)
            added_nodes += 1
            if props.get("unconstraineddelegation") and not props.get("isdc"):
                self.findings.append({
                    "id": "ad_computer_unconstrained_delegation",
                    "principal": cid,
                    "severity": "CRITICAL",
                    "detail": f"Non-DC computer '{cid}' has unconstrained delegation enabled.",
                })

        for tpl in data.get("cert_templates") or []:
            tname = str(tpl.get("name") or "<template>")
            if tpl.get("enrollee_supplies_subject") and tpl.get("client_auth") and not tpl.get("manager_approval"):
                self.findings.append({
                    "id": "adcs_esc1_template",
                    "principal": tname,
                    "severity": "CRITICAL",
                    "detail": f"ADCS certificate template '{tname}' allows enrollee-supplied SAN + Client Auth without manager approval (ESC1).",
                })

        for e in data.get("edges") or []:
            src = str(e.get("from") or e.get("src") or "").strip()
            dst = str(e.get("to") or e.get("dst") or "").strip()
            rel = str(e.get("relation") or e.get("label") or "Relates").strip()
            if src and dst:
                self.add_node(src, "user", provider="ad")
                self.add_node(dst, "group", provider="ad")
                self.add_edge(src, dst, rel)

        return {"added_nodes": added_nodes, "edge_count": len(data.get("edges") or [])}

    # ── D2: Kubernetes RBAC ingest ──
    def ingest_k8s_rbac(self, manifests: list[dict[str, Any]]) -> dict[str, Any]:
        """Audit Kubernetes Role/ClusterRole and RoleBinding/ClusterRoleBinding objects."""
        roles_high: set[str] = set()
        for obj in manifests or []:
            kind = str(obj.get("kind") or "")
            meta = obj.get("metadata") or {}
            name = str(meta.get("name") or "<unnamed>")
            if kind in ("ClusterRole", "Role"):
                is_hv = name == "cluster-admin"
                for rule in obj.get("rules") or []:
                    verbs = set(rule.get("verbs") or [])
                    resources = set(rule.get("resources") or [])
                    if "*" in verbs and ("*" in resources or "secrets" in resources):
                        is_hv = True
                        self.findings.append({
                            "id": "k8s_wildcard_rbac_role",
                            "principal": name,
                            "severity": "CRITICAL",
                            "detail": f"{kind} '{name}' grants wildcard verbs on {sorted(resources)}.",
                        })
                    elif "impersonate" in verbs or "pods/exec" in resources:
                        is_hv = True
                        self.findings.append({
                            "id": "k8s_privileged_rbac_verb",
                            "principal": name,
                            "severity": "HIGH",
                            "detail": f"{kind} '{name}' grants privileged verbs/resources ({sorted(verbs)} on {sorted(resources)}).",
                        })
                if is_hv:
                    roles_high.add(name)
                self.add_node(f"k8s:{kind}:{name}", "role", provider="k8s", high_value=is_hv)

        for obj in manifests or []:
            kind = str(obj.get("kind") or "")
            if kind not in ("ClusterRoleBinding", "RoleBinding"):
                continue
            ref = obj.get("roleRef") or {}
            rname = str(ref.get("name") or "")
            rkind = str(ref.get("kind") or "ClusterRole")
            rnode = f"k8s:{rkind}:{rname}"
            self.add_node(rnode, "role", provider="k8s", high_value=(rname == "cluster-admin" or rname in roles_high))
            for subj in obj.get("subjects") or []:
                sname = str(subj.get("name") or "")
                ns = str(subj.get("namespace") or "default")
                skind = str(subj.get("kind") or "ServiceAccount")
                snode = f"k8s:{skind}:{ns}/{sname}"
                self.add_node(snode, "k8s_sa", provider="k8s")
                self.add_edge(snode, rnode, "K8sBind")
                if rname == "cluster-admin" or rname in roles_high:
                    self.findings.append({
                        "id": "k8s_privileged_role_binding",
                        "principal": snode,
                        "severity": "CRITICAL",
                        "detail": f"{kind} grants high-privilege role '{rname}' to '{snode}'.",
                    })
        return {"manifest_count": len(manifests or [])}

    # ── D5: Multi-Cloud IAM (Azure / GCP / AWS) ingest ──
    def ingest_cloud_iam(self, doc: dict[str, Any], *, provider: str = "aws") -> dict[str, Any]:
        """Ingest normalized AWS/Azure/GCP IAM role assignments, exposed storage, and priv-esc edges."""
        prov = provider.lower().strip()
        for p in doc.get("principals") or []:
            pid = f"{prov}:{p.get('id') or p.get('name')}"
            roles = [str(r) for r in (p.get("roles") or [])]
            perms = [str(x) for x in (p.get("permissions") or [])]
            hv = bool(p.get("high_value")) or any(
                r.lower() in ("owner", "roles/owner", "administratoraccess", "global administrator")
                for r in roles
            )
            self.add_node(pid, "cloud_principal", provider=prov, high_value=hv, meta={"roles": roles})

            if "*" in perms or "*:*" in perms:
                self.findings.append({
                    "id": f"{prov}_iam_wildcard_permissions",
                    "principal": pid,
                    "severity": "CRITICAL",
                    "detail": f"Cloud principal '{pid}' holds wildcard permissions.",
                })
            if "iam:PassRole" in perms and any(x in perms for x in ("ec2:RunInstances", "lambda:CreateFunction")):
                self.findings.append({
                    "id": f"{prov}_iam_passrole_privesc",
                    "principal": pid,
                    "severity": "HIGH",
                    "detail": f"Principal '{pid}' combines iam:PassRole with compute creation (privilege escalation path).",
                })
            if "iam.serviceAccountTokenCreator" in perms or "roles/iam.serviceAccountTokenCreator" in roles:
                self.findings.append({
                    "id": "gcp_sa_token_creator",
                    "principal": pid,
                    "severity": "HIGH",
                    "detail": f"GCP principal '{pid}' can mint tokens for other service accounts.",
                })

            for target in p.get("can_assume") or []:
                tid = f"{prov}:{target}"
                self.add_node(tid, "role", provider=prov)
                self.add_edge(pid, tid, "AssumeRole")

        for bucket in doc.get("storage") or []:
            bname = str(bucket.get("name") or "<bucket>")
            if bucket.get("public"):
                self.findings.append({
                    "id": f"{prov}_public_storage_bucket",
                    "principal": bname,
                    "severity": "HIGH",
                    "detail": f"Publicly accessible {prov.upper()} storage bucket/container: '{bname}'.",
                })

        return {"provider": prov, "principals": len(doc.get("principals") or [])}

    # ── D3: Shortest Privilege-Escalation Paths ──
    def find_escalation_paths(self, start_id: str, *, max_depth: int = 8) -> list[dict[str, Any]]:
        """Find shortest paths from start_id to any high_value node via privilege edges."""
        if start_id not in self.nodes:
            return []
        adj: dict[str, list[IdentityEdge]] = {}
        for e in self.edges:
            if e.relation in _PRIV_EDGES:
                adj.setdefault(e.src, []).append(e)

        paths: list[dict[str, Any]] = []
        q: deque[tuple[str, list[dict[str, str]]]] = deque([(start_id, [])])
        visited = {start_id}
        while q:
            cur, hops = q.popleft()
            if len(hops) >= max_depth:
                continue
            for edge in adj.get(cur, []):
                if edge.dst in visited:
                    continue
                new_hops = [*hops, {"from": edge.src, "relation": edge.relation, "to": edge.dst}]
                dst_node = self.nodes.get(edge.dst)
                if dst_node and dst_node.high_value:
                    paths.append({
                        "start": start_id,
                        "target": edge.dst,
                        "target_provider": dst_node.provider,
                        "hop_count": len(new_hops),
                        "hops": new_hops,
                    })
                visited.add(edge.dst)
                q.append((edge.dst, new_hops))
        return paths

    def summary(self) -> dict[str, Any]:
        hv_nodes = [n.id for n in self.nodes.values() if n.high_value]
        return {
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "high_value_nodes": sorted(hv_nodes),
            "finding_count": len(self.findings),
            "findings": list(self.findings),
        }
