from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from typing import Any

from iam_pathfinder.models import CloudEnvironment, PolicyStatement, Principal


def _as_list(val: Any) -> list[str]:
    """Normalize a single string or list field from an IAM policy into a list of strings."""
    if val is None:
        return []
    if isinstance(val, list):
        return [str(v) for v in val]
    return [str(val)]


def _extract_principals(principal_block: Any) -> list[str]:
    """Extract all AWS, Service, or Federated principal identifiers from a Principal block."""
    if not principal_block:
        return []
    if isinstance(principal_block, str):
        return [principal_block]
    if isinstance(principal_block, dict):
        results: list[str] = []
        # Flatten principal categories (e.g., {"AWS": "...", "Service": "..."})
        for _, v in principal_block.items():
            results.extend(_as_list(v))
        return results
    return []


def parse_policy_document(doc: dict[str, Any], policy_name: str = "") -> list[PolicyStatement]:
    """Normalize an AWS IAM Policy JSON document into structured PolicyStatement objects."""
    raw_stmts = doc.get("Statement", [])
    # AWS IAM allows 'Statement' to be a single dict object or a list of dicts
    if isinstance(raw_stmts, dict):
        raw_stmts = [raw_stmts]

    statements: list[PolicyStatement] = []
    for stmt in raw_stmts:
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource", "*"))
        principals = _extract_principals(stmt.get("Principal"))
        statements.append(
            PolicyStatement(
                effect=stmt.get("Effect", "Deny"),  # Default to Deny if Effect is omitted
                actions=actions,
                resources=resources,
                principals=principals,
                conditions=stmt.get("Condition", {}),
                source_policy=policy_name,
            )
        )
    return statements


def action_matches(pattern: str, target_action: str) -> bool:
    """Perform case-insensitive AWS IAM wildcard matching (e.g., 'iam:*' matches 'iam:PassRole')."""
    return fnmatch.fnmatchcase(target_action.lower(), pattern.lower())


def resource_matches(pattern: str, target_resource: str) -> bool:
    """Check whether a target ARN matches a policy's Resource wildcard pattern."""
    if pattern == "*" or target_resource == "*":
        return True
    return fnmatch.fnmatchcase(target_resource.lower(), pattern.lower())


def is_action_allowed(
    statements: list[PolicyStatement],
    action: str,
    resource: str = "*",
) -> bool:
    """
    Evaluate effective AWS IAM authorization for an (action, resource) pair.
    Follows AWS evaluation logic: an explicit Deny anywhere overrides any Allow.
    """
    allowed = False
    for stmt in statements:
        action_hit = any(action_matches(pat, action) for pat in stmt.actions)
        resource_hit = any(resource_matches(r, resource) for r in stmt.resources)

        if action_hit and resource_hit:
            if stmt.effect.lower() == "deny":
                return False  # Explicit Deny immediately blocks access
            if stmt.effect.lower() == "allow":
                allowed = True
    return allowed


def has_admin_privileges(statements: list[PolicyStatement]) -> bool:
    """Determine whether a principal effectively holds unrestricted AdministratorAccess (* on *)."""
    return (
        is_action_allowed(statements, "iam:CreateUser", "*")
        and is_action_allowed(statements, "ec2:RunInstances", "*")
        and any(
            stmt.effect.lower() == "allow"
            and "*" in stmt.actions
            and "*" in stmt.resources
            for stmt in statements
        )
    )


def load_environment_from_json(data: dict[str, Any]) -> CloudEnvironment:
    """Load an AWS IAM JSON snapshot (managed policies, users, and roles) into a CloudEnvironment."""
    env = CloudEnvironment()
    policies_by_arn: dict[str, list[PolicyStatement]] = {}

    # 1. Index all managed policies by ARN so users/roles can attach them by reference
    for pol in data.get("policies", []):
        arn = pol["arn"]
        policies_by_arn[arn] = parse_policy_document(pol["document"], policy_name=arn)

    # 2. Parse IAM Users along with their attached managed policies and inline policies
    for user in data.get("users", []):
        stmts: list[PolicyStatement] = []
        for pol_arn in user.get("attached_policies", []):
            stmts.extend(policies_by_arn.get(pol_arn, []))
        for inline in user.get("inline_policies", []):
            stmts.extend(
                parse_policy_document(inline["document"], policy_name=inline.get("name", "inline"))
            )

        env.add_principal(
            Principal(
                arn=user["arn"],
                name=user["name"],
                kind="user",
                statements=stmts,
                is_admin=has_admin_privileges(stmts),
            )
        )

    # 3. Parse IAM Roles, their permission policies, and their AssumeRole trust policies
    for role in data.get("roles", []):
        stmts = []
        for pol_arn in role.get("attached_policies", []):
            stmts.extend(policies_by_arn.get(pol_arn, []))
        for inline in role.get("inline_policies", []):
            stmts.extend(
                parse_policy_document(inline["document"], policy_name=inline.get("name", "inline"))
            )

        trust_stmts = parse_policy_document(
            role.get("trust_policy", {}),
            policy_name=f"{role['name']}-trust",
        )
        env.add_principal(
            Principal(
                arn=role["arn"],
                name=role["name"],
                kind="role",
                statements=stmts,
                trust_statements=trust_stmts,
                is_admin=has_admin_privileges(stmts),
            )
        )

    return env


def _iter_tf_resources(tf_content: str, resource_type: str) -> list[tuple[str, str]]:
    """
    Extract (resource_name, body) tuples from Terraform HCL using balanced-brace counting.
    Handles arbitrary nesting depth and ignores braces inside quoted string literals.
    """
    results: list[tuple[str, str]] = []
    pattern = re.compile(rf'resource\s+"{re.escape(resource_type)}"\s+"([^"]+)"\s*\{{')
    pos = 0
    while True:
        match = pattern.search(tf_content, pos)
        if not match:
            break
        tf_id = match.group(1)
        start = match.end()
        depth = 1
        i = start
        in_str = False
        while i < len(tf_content) and depth > 0:
            ch = tf_content[i]
            # Toggle string state on unescaped double quotes
            if ch == '"' and (i == 0 or tf_content[i - 1] != "\\"):
                in_str = not in_str
            elif not in_str:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        results.append((tf_id, tf_content[start : i - 1]))
        pos = i
    return results


def _extract_jsonencode_payload(text: str, key: str) -> dict[str, Any] | None:
    """
    Locate `key = jsonencode(...)` using balanced parenthesis counting and parse it into a dict.
    """
    marker = re.search(rf'{key}\s*=\s*jsonencode\s*\(', text)
    if not marker:
        return None
    start = marker.end()
    depth = 1
    i = start
    in_str = False
    while i < len(text) and depth > 0:
        ch = text[i]
        if ch == '"' and (i == 0 or text[i - 1] != "\\"):
            in_str = not in_str
        elif not in_str:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
        i += 1
    raw_hcl = text[start : i - 1].strip()
    converted = _hcl_to_json(raw_hcl)
    try:
        return json.loads(converted)
    except json.JSONDecodeError:
        return None


def parse_terraform_hcl(tf_content: str, account_id: str = "123456789012") -> CloudEnvironment:
    """Parse Terraform HCL definitions for aws_iam_role and aws_iam_role_policy resources."""
    env = CloudEnvironment()

    # 1. Extract all aws_iam_role blocks and their AssumeRole trust policies
    for tf_id, body in _iter_tf_resources(tf_content, "aws_iam_role"):
        name_match = re.search(r'name\s*=\s*"([^"]+)"', body)
        role_name = name_match.group(1) if name_match else tf_id
        arn = f"arn:aws:iam::{account_id}:role/{role_name}"

        trust_stmts: list[PolicyStatement] = []
        trust_doc = _extract_jsonencode_payload(body, "assume_role_policy")
        if trust_doc:
            trust_stmts = parse_policy_document(trust_doc, policy_name=f"{role_name}-trust")

        env.add_principal(
            Principal(
                arn=arn,
                name=role_name,
                kind="role",
                trust_statements=trust_stmts,
            )
        )

    # 2. Extract aws_iam_role_policy blocks and attach their statements to the referenced role
    for pol_id, body in _iter_tf_resources(tf_content, "aws_iam_role_policy"):
        role_ref = re.search(r'role\s*=\s*aws_iam_role\.([a-zA-Z0-9_-]+)\.id', body)
        pol_doc = _extract_jsonencode_payload(body, "policy")
        if role_ref and pol_doc:
            target_tf_id = role_ref.group(1)
            stmts = parse_policy_document(pol_doc, policy_name=pol_id)
            for p in env.principals.values():
                if p.name == target_tf_id or p.arn.endswith(f"/{target_tf_id}"):
                    p.statements.extend(stmts)
                    p.is_admin = has_admin_privileges(p.statements)

    return env


def _hcl_to_json(hcl_obj: str) -> str:
    """Convert Terraform HCL key=value map syntax inside jsonencode() into valid JSON."""
    # Split on quoted strings so we only rewrite unquoted HCL keys (e.g. Version = -> "Version":)
    parts = re.split(r'("(?:\\.|[^"\\])*")', hcl_obj)
    for idx in range(0, len(parts), 2):
        parts[idx] = re.sub(r'(\b[A-Za-z_][A-Za-z0-9_]*)\s*=', r'"\1":', parts[idx])
    converted = "".join(parts)
    # Strip trailing commas before closing braces or brackets to satisfy strict JSON
    converted = re.sub(r',\s*([\}\]])', r'\1', converted)
    return converted


def load_file(path: str | Path) -> CloudEnvironment:
    """Auto-detect file format (.tf Terraform HCL vs .json IAM snapshot) and load it."""
    p = Path(path)
    content = p.read_text(encoding="utf-8")
    if p.suffix == ".tf":
        return parse_terraform_hcl(content)
    return load_environment_from_json(json.loads(content))