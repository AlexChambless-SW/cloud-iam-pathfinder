from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from iam_pathfinder.graph import AttackPath, EscalationEdge


@dataclass
class RemediationPatch:
    """Represents a concrete least-privilege IAM guardrail patch to sever an escalation edge."""

    principal_arn: str
    technique: str
    summary: str
    policy_document: dict[str, Any]


def generate_patch_for_edge(edge: EscalationEdge) -> RemediationPatch:
    """Generate a targeted AWS IAM JSON remediation policy for a single EscalationEdge."""
    # 1. Sever PassRole + Compute Hijacks (Lambda / EC2) using PassedToService & Resource scoping
    if edge.technique in ("PASSROLE_LAMBDA_HIJACK", "PASSROLE_EC2_HIJACK"):
        allowed_service = (
            "lambda.amazonaws.com"
            if edge.technique == "PASSROLE_LAMBDA_HIJACK"
            else "ec2.amazonaws.com"
        )
        return RemediationPatch(
            principal_arn=edge.source_arn,
            technique=edge.technique,
            summary=(
                f"Block {edge.source_arn} from passing privileged role {edge.target_arn} "
                f"to {allowed_service} via an explicit Deny guardrail."
            ),
            policy_document={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyPrivilegedPassRoleEscalation",
                        "Effect": "Deny",
                        "Action": "iam:PassRole",
                        "Resource": edge.target_arn,
                        "Condition": {
                            "StringEquals": {"iam:PassedToService": allowed_service}
                        },
                    }
                ],
            },
        )

    # 2. Sever Direct IAM Policy Mutation (AttachUserPolicy / PutRolePolicy / CreatePolicyVersion)
    if edge.technique == "IAM_POLICY_MUTATION":
        return RemediationPatch(
            principal_arn=edge.source_arn,
            technique=edge.technique,
            summary=(
                f"Deny {edge.source_arn} from attaching or mutating AdministratorAccess "
                f"via {', '.join(edge.required_actions)}."
            ),
            policy_document={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyAdminPolicyAttachment",
                        "Effect": "Deny",
                        "Action": edge.required_actions,
                        "Resource": "*",
                        "Condition": {
                            "ArnEquals": {
                                "iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"
                            }
                        },
                    }
                ],
            },
        )

    # 3. Harden Cross-Role Assumption (sts:AssumeRole) with strict MFA enforcement
    if edge.technique == "STS_ASSUME_ROLE":
        return RemediationPatch(
            principal_arn=edge.target_arn,
            technique=edge.technique,
            summary=(
                f"Require hardware/virtual MFA on {edge.target_arn}'s trust policy "
                f"before {edge.source_arn} can assume it."
            ),
            policy_document={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "RequireMFAForRoleAssumption",
                        "Effect": "Deny",
                        "Action": "sts:AssumeRole",
                        "Resource": edge.target_arn,
                        "Condition": {
                            "BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}
                        },
                    }
                ],
            },
        )

    # 4. Fallback guardrail for Trust Policy Takeover or User Credential Minting
    return RemediationPatch(
        principal_arn=edge.source_arn,
        technique=edge.technique,
        summary=(
            f"Explicitly deny {', '.join(edge.required_actions)} targeting {edge.target_arn}."
        ),
        policy_document={
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "DenyPrivilegeEscalationPrimitive",
                    "Effect": "Deny",
                    "Action": edge.required_actions,
                    "Resource": edge.target_arn,
                }
            ],
        },
    )


def generate_remediation_plan(paths: list[AttackPath]) -> list[RemediationPatch]:
    """
    Deduplicate escalation edges across all discovered AttackPaths and return
    the minimal set of IAM patches needed to break every privilege-escalation chain.
    """
    seen_edges: set[tuple[str, str, str]] = set()
    patches: list[RemediationPatch] = []

    for path in paths:
        for edge in path.hops:
            # Skip the terminal virtual edge from an existing Admin principal to the Admin sink
            if edge.technique == "DIRECT_ADMIN_POLICY":
                continue
            key = (edge.source_arn, edge.target_arn, edge.technique)
            if key not in seen_edges:
                seen_edges.add(key)
                patches.append(generate_patch_for_edge(edge))

    return patches