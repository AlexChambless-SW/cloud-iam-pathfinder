from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class PolicyStatement:
    effect: str  # "Allow" or "Deny"
    actions: list[str]
    resources: list[str]
    principals: list[str] = field(default_factory=list)
    conditions: dict[str, Any] = field(default_factory=dict)
    source_policy: str = ""


@dataclass
class Principal:
    arn: str
    name: str
    kind: str  # "user", "role", "group", "service"
    statements: list[PolicyStatement] = field(default_factory=list)
    trust_statements: list[PolicyStatement] = field(default_factory=list)
    is_admin: bool = False


@dataclass
class CloudEnvironment:
    principals: dict[str, Principal] = field(default_factory=dict)

    def add_principal(self, principal: Principal) -> None:
        self.principals[principal.arn] = principal