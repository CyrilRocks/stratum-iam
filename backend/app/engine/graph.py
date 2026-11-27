from __future__ import annotations

import networkx as nx

from app.models import (
    AttackGraphResult,
    AttackPath,
    CloudEnvironmentSnapshot,
    GraphEdge,
    GraphNode,
)


def build_attack_graph(snapshot: CloudEnvironmentSnapshot) -> AttackGraphResult:
    """Build a directed multi-cloud IAM & network blast-radius graph."""
    g = nx.DiGraph()
    nodes_map: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []

    def add_node(node: GraphNode) -> None:
        nodes_map[node.id] = node
        g.add_node(node.id)

    def add_edge(source: str, target: str, relation: str, risky: bool = False) -> None:
        if source in nodes_map and target in nodes_map:
            g.add_edge(source, target, relation=relation, risky=risky)
            edges.append(GraphEdge(source=source, target=target, relation=relation, risky=risky))

    # 1. Federation Nodes
    for fed in snapshot.federations:
        risk = "CRITICAL" if (fed.protocol == "SAML2" and not fed.require_signed_assertions) else (
            "MEDIUM" if not fed.short_lived_tokens else "LOW"
        )
        add_node(
            GraphNode(
                id=fed.id,
                label=fed.name,
                node_type="federation",
                provider=fed.protocol,
                risk_level=risk,  # type: ignore[arg-type]
                metadata={"issuer": fed.issuer, "signed": fed.require_signed_assertions},
            )
        )

    # 2. Identity & Role Nodes
    for ident in snapshot.identities:
        ntype = "role" if ident.kind == "iam_role" else "identity"
        risk = "CRITICAL" if (ident.standing_admin and not ident.mfa_enabled) else (
            "HIGH" if (ident.standing_admin or ident.access_keys_age_days > 90) else "LOW"
        )
        add_node(
            GraphNode(
                id=ident.id,
                label=ident.name,
                node_type=ntype,  # type: ignore[arg-type]
                provider=ident.provider.value,
                risk_level=risk,  # type: ignore[arg-type]
                metadata={
                    "kind": ident.kind,
                    "mfa": ident.mfa_enabled,
                    "standing_admin": ident.standing_admin,
                },
            )
        )

    # 3. Policy Nodes
    for pol in snapshot.iam_policies:
        has_wildcard = any("*" in s.actions and "*" in s.resources for s in pol.statements if s.effect == "Allow")
        has_broad = any(
            (any(a == "*" or a.endswith(":*") for a in s.actions) or "*" in s.resources)
            for s in pol.statements
            if s.effect == "Allow"
        )
        risk = "CRITICAL" if has_wildcard else ("HIGH" if has_broad else "LOW")
        add_node(
            GraphNode(
                id=pol.id,
                label=pol.name,
                node_type="policy",
                provider=pol.provider.value,
                risk_level=risk,  # type: ignore[arg-type]
                metadata={"statements": len(pol.statements)},
            )
        )

    # 4. Network Nodes
    for net in snapshot.network_rules:
        exposed = net.cidr == "0.0.0.0/0" and any(p in {22, 3389, 5432, 3306, 1433} for p in net.ports)
        risk = "CRITICAL" if exposed else ("MEDIUM" if not net.waf_attached else "LOW")
        add_node(
            GraphNode(
                id=net.id,
                label=f"{net.name} ({net.cidr})",
                node_type="network",
                provider=net.provider.value,
                risk_level=risk,  # type: ignore[arg-type]
                metadata={"ports": net.ports, "waf": net.waf_attached},
            )
        )

    # 5. Data Assets & KMS Nodes
    for asset in snapshot.data_assets:
        risk = "CRITICAL" if asset.public_access else ("HIGH" if (asset.contains_pii and not asset.cmk_encrypted) else "MEDIUM")
        add_node(
            GraphNode(
                id=asset.id,
                label=asset.name,
                node_type="asset",
                provider=asset.provider.value,
                risk_level=risk,  # type: ignore[arg-type]
                metadata={"crown_jewel": asset.crown_jewel, "cmk": asset.cmk_encrypted, "public": asset.public_access},
            )
        )
        if asset.kms_key_id and asset.kms_key_id not in nodes_map:
            add_node(
                GraphNode(
                    id=asset.kms_key_id,
                    label=f"KMS:{asset.kms_key_id}",
                    node_type="kms",
                    provider=asset.provider.value,
                    risk_level="LOW",
                )
            )

    # Connect Federation -> Target Roles
    for fed in snapshot.federations:
        risky_fed = (fed.protocol == "SAML2" and not fed.require_signed_assertions) or not fed.external_id_enforced
        for role_id in fed.target_roles:
            add_edge(fed.id, role_id, "federates_into", risky=risky_fed)

    # Connect Identities -> Federation & AssumeRole
    for ident in snapshot.identities:
        if ident.federated_via:
            add_edge(ident.id, ident.federated_via, "authenticates_via", risky=not ident.mfa_enabled)
        for target_role in ident.can_assume:
            add_edge(ident.id, target_role, "sts:AssumeRole", risky=(ident.standing_admin or not ident.mfa_enabled))

    # Connect Identities/Roles -> Policies -> Data Assets / KMS
    for pol in snapshot.iam_policies:
        is_wildcard = nodes_map[pol.id].risk_level in {"CRITICAL", "HIGH"}
        for principal_id in pol.attached_to:
            add_edge(principal_id, pol.id, "attached_policy", risky=is_wildcard)

        actions_flat = {a.lower() for s in pol.statements if s.effect == "Allow" for a in s.actions}
        resources_flat = {r for s in pol.statements if s.effect == "Allow" for r in s.resources}
        grants_all = "*" in actions_flat or any(a.endswith(":*") for a in actions_flat)
        grants_decrypt = grants_all or any("kms:decrypt" in a for a in actions_flat)
        grants_data = grants_all or any(k in a for a in actions_flat for k in ("s3:", "bigquery", "sap:", "getobject"))

        for asset in snapshot.data_assets:
            if "*" in resources_flat or any(asset.name in r or "prod" in r for r in resources_flat):
                if grants_data:
                    add_edge(pol.id, asset.id, "grants_data_access", risky=is_wildcard)
            if asset.kms_key_id and grants_decrypt and ("*" in resources_flat or asset.kms_key_id in resources_flat):
                add_edge(pol.id, asset.kms_key_id, "kms:Decrypt", risky=is_wildcard)
                add_edge(asset.kms_key_id, asset.id, "protects_data", risky=False)

    # Connect Network Rules -> Data Assets
    for net in snapshot.network_rules:
        risky_net = nodes_map[net.id].risk_level == "CRITICAL"
        for target_id in net.target_asset_ids:
            add_edge(net.id, target_id, "network_ingress", risky=risky_net)

    # Discover Attack Paths from Entry Nodes (human, contractor, service_principal, open network) -> Crown Jewels
    entry_ids = [
        n.id
        for n in nodes_map.values()
        if (n.node_type in {"identity", "network"} and n.risk_level in {"CRITICAL", "HIGH"})
    ]
    crown_jewels = [a.id for a in snapshot.data_assets if a.crown_jewel]

    attack_paths: list[AttackPath] = []
    idx = 1
    for entry in entry_ids:
        for target in crown_jewels:
            if not nx.has_path(g, entry, target):
                continue
            for path in nx.all_simple_paths(g, source=entry, target=target, cutoff=6):
                # Score path by risky edges and node risk
                risk_score = 45
                for u, v in zip(path, path[1:]):
                    if g.edges[u, v].get("risky"):
                        risk_score += 15
                for nid in path:
                    if nodes_map[nid].risk_level == "CRITICAL":
                        risk_score += 10
                    elif nodes_map[nid].risk_level == "HIGH":
                        risk_score += 5
                risk_score = min(100, risk_score)
                hop_labels = [nodes_map[nid].label for nid in path]
                attack_paths.append(
                    AttackPath(
                        path_id=f"PATH-{idx:02d}",
                        entry_node=nodes_map[entry].label,
                        target_crown_jewel=nodes_map[target].label,
                        hops=path,
                        hop_labels=hop_labels,
                        risk_score=risk_score,
                        summary=" -> ".join(hop_labels),
                    )
                )
                idx += 1
                if len(attack_paths) >= 12:
                    break

    attack_paths.sort(key=lambda p: p.risk_score, reverse=True)
    reachable_assets = {p.hops[-1] for p in attack_paths}
    blast_pct = round((len(reachable_assets) / max(1, len(snapshot.data_assets))) * 100.0, 1)

    return AttackGraphResult(
        nodes=list(nodes_map.values()),
        edges=edges,
        attack_paths=attack_paths[:8],
        blast_radius_percentage=blast_pct,
    )
