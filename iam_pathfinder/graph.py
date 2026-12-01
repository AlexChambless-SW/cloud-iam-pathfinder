from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from iam_pathfinder.models import CloudEnvironment, Principal
from iam_pathfinder.parser import is_action_allowed

# Virtual sink node representing unrestricted administrative control over the AWS account
ADMIN_SINK_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


@dataclass
class EscalationEdge:
    """Represents a single directed privilege-escalation or lateral-movement step between nodes."""

    source_arn: str
    target_arn: str
    technique: str
    mitre_id: str
    required_actions: list[str]
    severity: str  # "CRITICAL" or "HIGH"
    description: str


@dataclass
class AttackPath:
    """Represents a complete multi-hop escalation chain from a non-admin identity to Admin."""

    start_arn: str
    start_name: str
    target_arn: str
    hops: list[EscalationEdge] = field(default_factory=list)

    @property
    def hop_count(self) -> int:
        return len(self.hops)

    @property
    def severity(self) -> str:
        # 1-hop direct escalations are CRITICAL; multi-hop transitive chains are HIGH
        if self.hop_count == 1:
            return "CRITICAL"
        return "HIGH"


class IAMAttackGraph:
    """Directed graph modeling AWS IAM principals and privilege-escalation vectors."""

    def __init__(self, env: CloudEnvironment) -> None:
        self.env = env
        # Adjacency list mapping each principal ARN to its outgoing EscalationEdges
        self.edges: dict[str, list[EscalationEdge]] = {arn: [] for arn in env.principals}
        self.edges[ADMIN_SINK_ARN] = []
        self._build_graph()

    def _add_edge(self, edge: EscalationEdge) -> None:
        """Append a directed escalation edge to the graph's adjacency list."""
        self.edges.setdefault(edge.source_arn, []).append(edge)

    def _role_trusts_principal(self, role: Principal, caller: Principal) -> bool:
        """Check whether a role's AssumeRolePolicyDocument allows `caller` to assume it."""
        if role.kind != "role":
            return False
        # Extract the 12-digit AWS account ID from the caller's ARN (arn:aws:iam::<account>:...)
        account_prefix = caller.arn.split(":")[4] if len(caller.arn.split(":")) > 4 else ""
        root_arn = f"arn:aws:iam::{account_prefix}:root" if account_prefix else ""

        for stmt in role.trust_statements:
            if stmt.effect.lower() != "allow":
                continue
            if not any("sts:assumerole" in a.lower() or a == "*" for a in stmt.actions):
                continue
            for trusted in stmt.principals:
                # Trust policies may reference the exact ARN, the account root, or wildcard '*'
                if trusted in ("*", caller.arn, root_arn, account_prefix):
                    return True
        return False

    def _role_trusts_service(self, role: Principal, service_principal: str) -> bool:
        """Check whether an AWS service (e.g., ec2.amazonaws.com, lambda.amazonaws.com) can assume `role`."""
        if role.kind != "role":
            return False
        for stmt in role.trust_statements:
            if stmt.effect.lower() != "allow":
                continue
            if not any("sts:assumerole" in a.lower() or a == "*" for a in stmt.actions):
                continue
            if any(p.lower() == service_principal.lower() or p == "*" for p in stmt.principals):
                return True
        return False

    def _build_graph(self) -> None:
        """Synthesize all directed privilege-escalation edges across every principal in the environment."""
        principals = list(self.env.principals.values())

        for src in principals:
            # Principals that already hold AdministratorAccess connect directly to the Admin sink
            if src.is_admin:
                self._add_edge(
                    EscalationEdge(
                        source_arn=src.arn,
                        target_arn=ADMIN_SINK_ARN,
                        technique="DIRECT_ADMIN_POLICY",
                        mitre_id="T1078.004",
                        required_actions=["*"],
                        severity="CRITICAL",
                        description=f"{src.name} already holds unrestricted AdministratorAccess (* on *).",
                    )
                )
                continue

            # Vector 1: Direct IAM Policy Mutation -> Self-escalation to AdministratorAccess
            self_escalation_actions = [
                "iam:AttachUserPolicy",
                "iam:AttachRolePolicy",
                "iam:PutUserPolicy",
                "iam:PutRolePolicy",
                "iam:CreatePolicyVersion",
            ]
            for act in self_escalation_actions:
                if is_action_allowed(src.statements, act, "*"):
                    self._add_edge(
                        EscalationEdge(
                            source_arn=src.arn,
                            target_arn=ADMIN_SINK_ARN,
                            technique="IAM_POLICY_MUTATION",
                            mitre_id="T1098.003",
                            required_actions=[act],
                            severity="CRITICAL",
                            description=(
                                f"{src.name} can invoke {act} on '*' to attach AdministratorAccess "
                                "directly to itself."
                            ),
                        )
                    )
                    break

            # Evaluate pairwise escalation edges from `src` to every other principal `dst`
            for dst in principals:
                if src.arn == dst.arn:
                    continue

                # Vector 2: Cross-Role Assumption (requires both sts:AssumeRole permission and mutual trust)
                if (
                    dst.kind == "role"
                    and is_action_allowed(src.statements, "sts:AssumeRole", dst.arn)
                    and self._role_trusts_principal(dst, src)
                ):
                    self._add_edge(
                        EscalationEdge(
                            source_arn=src.arn,
                            target_arn=dst.arn,
                            technique="STS_ASSUME_ROLE",
                            mitre_id="T1550.001",
                            required_actions=["sts:AssumeRole"],
                            severity="HIGH",
                            description=f"{src.name} can assume role {dst.name} via sts:AssumeRole.",
                        )
                    )

                # Vector 3: iam:PassRole + Compute Execution Hijack (Lambda or EC2)
                if dst.kind == "role" and is_action_allowed(src.statements, "iam:PassRole", dst.arn):
                    if is_action_allowed(src.statements, "lambda:CreateFunction", "*") and self._role_trusts_service(
                        dst, "lambda.amazonaws.com"
                    ):
                        self._add_edge(
                            EscalationEdge(
                                source_arn=src.arn,
                                target_arn=dst.arn,
                                technique="PASSROLE_LAMBDA_HIJACK",
                                mitre_id="T1098.003",
                                required_actions=["iam:PassRole", "lambda:CreateFunction"],
                                severity="CRITICAL",
                                description=(
                                    f"{src.name} can pass role {dst.name} to a new Lambda function "
                                    "and execute code with its permissions."
                                ),
                            )
                        )
                    elif is_action_allowed(src.statements, "ec2:RunInstances", "*") and self._role_trusts_service(
                        dst, "ec2.amazonaws.com"
                    ):
                        self._add_edge(
                            EscalationEdge(
                                source_arn=src.arn,
                                target_arn=dst.arn,
                                technique="PASSROLE_EC2_HIJACK",
                                mitre_id="T1098.003",
                                required_actions=["iam:PassRole", "ec2:RunInstances"],
                                severity="CRITICAL",
                                description=(
                                    f"{src.name} can launch an EC2 instance with instance profile {dst.name} "
                                    "and retrieve its credentials via IMDS."
                                ),
                            )
                        )

                # Vector 4: AssumeRole Trust Policy Backdoor (iam:UpdateAssumeRolePolicy)
                if dst.kind == "role" and is_action_allowed(src.statements, "iam:UpdateAssumeRolePolicy", dst.arn):
                    self._add_edge(
                        EscalationEdge(
                            source_arn=src.arn,
                            target_arn=dst.arn,
                            technique="TRUST_POLICY_TAKEOVER",
                            mitre_id="T1098.003",
                            required_actions=["iam:UpdateAssumeRolePolicy"],
                            severity="CRITICAL",
                            description=(
                                f"{src.name} can rewrite {dst.name}'s trust policy and assume it."
                            ),
                        )
                    )

                # Vector 5: IAM User Credential Minting (AccessKey / Console Password takeover)
                if dst.kind == "user":
                    for cred_act in ("iam:CreateAccessKey", "iam:CreateLoginProfile"):
                        if is_action_allowed(src.statements, cred_act, dst.arn):
                            self._add_edge(
                                EscalationEdge(
                                    source_arn=src.arn,
                                    target_arn=dst.arn,
                                    technique="USER_CREDENTIAL_MINTING",
                                    mitre_id="T1098.001",
                                    required_actions=[cred_act],
                                    severity="CRITICAL",
                                    description=(
                                        f"{src.name} can generate new credentials for user {dst.name} via {cred_act}."
                                    ),
                                )
                            )
                            break

    def find_shortest_admin_path(self, start_arn: str) -> AttackPath | None:
        """Run Breadth-First Search (BFS) from `start_arn` to find the shortest path to Admin."""
        start_principal = self.env.principals.get(start_arn)
        if not start_principal or start_principal.is_admin:
            return None

        # BFS queue stores tuples of (current_node_arn, list_of_edges_taken_so_far)
        queue: deque[tuple[str, list[EscalationEdge]]] = deque([(start_arn, [])])
        visited: set[str] = {start_arn}

        while queue:
            current_arn, path = queue.popleft()
            for edge in self.edges.get(current_arn, []):
                next_path = path + [edge]
                # Stop as soon as we reach the AdministratorAccess sink (guaranteed shortest path)
                if edge.target_arn == ADMIN_SINK_ARN:
                    return AttackPath(
                        start_arn=start_arn,
                        start_name=start_principal.name,
                        target_arn=ADMIN_SINK_ARN,
                        hops=next_path,
                    )
                if edge.target_arn not in visited:
                    visited.add(edge.target_arn)
                    queue.append((edge.target_arn, next_path))

        return None

    def find_all_escalation_paths(self) -> list[AttackPath]:
        """Scan every non-admin principal and return all discovered privilege-escalation chains."""
        findings: list[AttackPath] = []
        for arn, principal in self.env.principals.items():
            if principal.is_admin:
                continue
            path = self.find_shortest_admin_path(arn)
            if path:
                findings.append(path)
        return findings