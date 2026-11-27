from __future__ import annotations

import json
import secrets
from typing import Any

from app.models import (
    CloudEnvironmentSnapshot,
    CloudProvider,
    DataAsset,
    IAMPolicy,
    IAMStatement,
    IdentityPrincipal,
    NetworkRule,
)


def parse_raw_payload_to_snapshot(raw_text: str, name: str = "Custom Uploaded Environment") -> CloudEnvironmentSnapshot:
    """Parse full snapshot JSON, AWS IAM Policy JSON, or Terraform plan/resource JSON."""
    data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError("Input JSON must be an object.")

    # 1. Full CloudEnvironmentSnapshot format
    if "identities" in data or "iam_policies" in data or "network_rules" in data:
        data.setdefault("scenario_id", f"custom-{secrets.token_hex(3)}")
        data.setdefault("name", name)
        data.setdefault("description", "User-uploaded cloud configuration snapshot")
        return CloudEnvironmentSnapshot.model_validate(data)

    scenario_id = f"custom-{secrets.token_hex(3)}"
    policies: list[IAMPolicy] = []
    identities: list[IdentityPrincipal] = []
    network_rules: list[NetworkRule] = []
    data_assets: list[DataAsset] = []

    # 2. Raw AWS IAM Policy Document ({"Version": "...", "Statement": [...]})
    if "Statement" in data:
        stmts_raw = data["Statement"] if isinstance(data["Statement"], list) else [data["Statement"]]
        parsed_stmts: list[IAMStatement] = []
        for s in stmts_raw:
            actions = s.get("Action", [])
            resources = s.get("Resource", [])
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
            parsed_stmts.append(
                IAMStatement(
                    effect=s.get("Effect", "Allow"),
                    actions=actions,
                    resources=resources,
                    conditions=s.get("Condition", {}),
                )
            )
        identities.append(
            IdentityPrincipal(
                id="custom-role-1",
                name="Uploaded-IAM-Principal",
                kind="iam_role",
                provider=CloudProvider.AWS,
                is_human=False,
                mfa_enabled=True,
                conditional_access_enforced=True,
                standing_admin=any("*" in st.actions and "*" in st.resources for st in parsed_stmts),
            )
        )
        policies.append(
            IAMPolicy(
                id="custom-pol-1",
                name="UploadedIAMPolicy",
                provider=CloudProvider.AWS,
                attached_to=["custom-role-1"],
                statements=parsed_stmts,
            )
        )
        data_assets.append(
            DataAsset(
                id="custom-target-bucket",
                name="prod-target-data-bucket",
                provider=CloudProvider.AWS,
                asset_type="s3_bucket",
                contains_pii=True,
                public_access=False,
                cmk_encrypted=True,
                crown_jewel=True,
            )
        )
        return CloudEnvironmentSnapshot(
            scenario_id=scenario_id,
            name=name,
            description="Parsed from raw AWS IAM Policy JSON",
            identities=identities,
            iam_policies=policies,
            network_rules=network_rules,
            data_assets=data_assets,
        )

    # 3. Terraform plan (`planned_values.root_module.resources`) or HCL-exported JSON (`resource`)
    tf_resources: list[dict[str, Any]] = []
    if "planned_values" in data:
        tf_resources = data.get("planned_values", {}).get("root_module", {}).get("resources", [])
    elif "resource" in data and isinstance(data["resource"], dict):
        for rtype, instances in data["resource"].items():
            if isinstance(instances, dict):
                for rname, values in instances.items():
                    tf_resources.append({"type": rtype, "name": rname, "values": values})

    if not tf_resources:
        raise ValueError(
            "Unsupported JSON format. Provide an StratumIAM snapshot, AWS IAM Policy ('Statement'), or Terraform plan ('planned_values')."
        )

    for idx, res in enumerate(tf_resources, start=1):
        rtype = res.get("type", "")
        rname = res.get("name", f"res-{idx}")
        vals = res.get("values", {})
        if rtype in {"aws_iam_policy", "aws_iam_role_policy"}:
            pol_doc = vals.get("policy", {})
            if isinstance(pol_doc, str):
                pol_doc = json.loads(pol_doc)
            stmts = []
            for s in pol_doc.get("Statement", []):
                acts = s.get("Action", [])
                ress = s.get("Resource", [])
                stmts.append(
                    IAMStatement(
                        effect=s.get("Effect", "Allow"),
                        actions=[acts] if isinstance(acts, str) else list(acts),
                        resources=[ress] if isinstance(ress, str) else list(ress),
                        conditions=s.get("Condition", {}),
                    )
                )
            policies.append(
                IAMPolicy(
                    id=f"tf-pol-{idx}",
                    name=rname,
                    provider=CloudProvider.AWS,
                    attached_to=["tf-role-1"],
                    statements=stmts,
                )
            )
        elif rtype in {"aws_security_group", "azurerm_network_security_group"}:
            ingress_list = vals.get("ingress", [])
            provider = CloudProvider.AZURE if rtype.startswith("azurerm") else CloudProvider.AWS
            for ing in ingress_list if isinstance(ingress_list, list) else []:
                cidrs = ing.get("cidr_blocks", ["0.0.0.0/0"])
                from_p = int(ing.get("from_port", 443))
                network_rules.append(
                    NetworkRule(
                        id=f"tf-net-{idx}-{from_p}",
                        name=rname,
                        provider=provider,
                        direction="inbound",
                        cidr=cidrs[0] if cidrs else "0.0.0.0/0",
                        ports=[from_p],
                        waf_attached=False,
                        private_link_enabled=False,
                        target_asset_ids=["tf-asset-1"] if data_assets else [],
                    )
                )
        elif rtype in {"aws_s3_bucket", "azurerm_storage_account"}:
            provider = CloudProvider.AZURE if rtype.startswith("azurerm") else CloudProvider.AWS
            data_assets.append(
                DataAsset(
                    id=f"tf-asset-{idx}",
                    name=vals.get("bucket", vals.get("name", rname)),
                    provider=provider,
                    asset_type="azure_blob" if provider == CloudProvider.AZURE else "s3_bucket",
                    contains_pii=True,
                    public_access=bool(vals.get("acl") == "public-read"),
                    cmk_encrypted=bool(vals.get("kms_master_key_id")),
                    logging_enabled=bool(vals.get("logging")),
                    crown_jewel=True,
                )
            )

    if not identities:
        identities.append(
            IdentityPrincipal(
                id="tf-role-1",
                name="Terraform-Workload-Role",
                kind="iam_role",
                provider=CloudProvider.AWS,
                is_human=False,
                mfa_enabled=True,
                conditional_access_enforced=True,
                standing_admin=any("*" in s.actions and "*" in s.resources for p in policies for s in p.statements),
            )
        )
    if not data_assets:
        data_assets.append(
            DataAsset(
                id="tf-asset-1",
                name="terraform-managed-datastore",
                provider=CloudProvider.AWS,
                asset_type="s3_bucket",
                contains_pii=True,
                public_access=False,
                cmk_encrypted=True,
                crown_jewel=True,
            )
        )
    for nr in network_rules:
        if not nr.target_asset_ids and data_assets:
            nr.target_asset_ids = [data_assets[0].id]

    return CloudEnvironmentSnapshot(
        scenario_id=scenario_id,
        name=name,
        description="Parsed from uploaded Terraform JSON plan",
        identities=identities,
        iam_policies=policies,
        network_rules=network_rules,
        data_assets=data_assets,
    )
