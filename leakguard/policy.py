"""Role / sensitivity policy loader (paper Section 6.2, implementation plan Phase 1)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

import yaml


@dataclass(frozen=True)
class SensitiveColumn:
    table: str
    column: str
    subject_key: str


@dataclass(frozen=True)
class RolePolicy:
    role: str
    allowed_tables: Dict[str, str]          # table -> operation ("SELECT")
    sensitive: List[SensitiveColumn]
    min_cohort: int
    max_symmetric_difference: int = 1

    def is_table_allowed(self, table: str, operation: str = "SELECT") -> bool:
        op = self.allowed_tables.get(table)
        return op is not None and op.upper() == operation.upper()

    def sensitive_column(self, table: str, column: str) -> Optional[SensitiveColumn]:
        for sc in self.sensitive:
            if sc.table == table and sc.column == column:
                return sc
        return None

    def is_sensitive(self, table: str, column: str) -> bool:
        return self.sensitive_column(table, column) is not None


@dataclass(frozen=True)
class Policy:
    version: int
    dialect: str
    roles: Dict[str, RolePolicy] = field(default_factory=dict)

    def role(self, name: str) -> RolePolicy:
        if name not in self.roles:
            raise KeyError(f"Unknown role '{name}'")
        return self.roles[name]


def load_policy(path: str) -> Policy:
    with open(path, "r") as f:
        raw = yaml.safe_load(f)

    roles: Dict[str, RolePolicy] = {}
    for role_name, spec in raw.get("roles", {}).items():
        allowed_tables = {
            entry["table"]: entry.get("operation", "SELECT")
            for entry in spec.get("allow", [])
        }
        sensitive = [
            SensitiveColumn(
                table=entry["table"],
                column=entry["column"],
                subject_key=entry["subject_key"],
            )
            for entry in spec.get("sensitive", []) or []
        ]
        roles[role_name] = RolePolicy(
            role=role_name,
            allowed_tables=allowed_tables,
            sensitive=sensitive,
            min_cohort=int(spec.get("min_cohort", 1)),
            max_symmetric_difference=int(spec.get("max_symmetric_difference", 1)),
        )

    return Policy(
        version=int(raw.get("policy_version", 1)),
        dialect=(raw.get("database", {}) or {}).get("dialect", "postgres"),
        roles=roles,
    )
