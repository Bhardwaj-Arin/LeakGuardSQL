"""Session state keyed by (user_id, role_id, policy_version) (paper Sec 6.2 /
implementation plan Sec 3 & Phase 3).

Blocked query results are never inserted into the session's public
knowledge state -- only rows that were actually released are committed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Set, Tuple

from .constraints import ConstraintRow, ProtectedCell

Principal = Tuple[str, str, int]  # (user_id, role_id, policy_version)


@dataclass
class Session:
    principal: Principal
    committed_rows: List[ConstraintRow] = field(default_factory=list)
    known_cells: List[ProtectedCell] = field(default_factory=list)
    released_supports: List[Set[object]] = field(default_factory=list)  # for pairwise-diff baseline
    query_count: int = 0

    def commit(self, rows: List[ConstraintRow]) -> None:
        for r in rows:
            for c in r.coeffs:
                if c not in self.known_cells:
                    self.known_cells.append(c)
            self.committed_rows.append(r)
            self.released_supports.append(set(r.coeffs.keys()))
        self.query_count += 1


class SessionStore:
    """In-memory session store. A production deployment would persist this
    per Sec 9.1 (session identity bound to authenticated user-role-policy,
    with explicit expiration)."""

    def __init__(self):
        self._sessions: Dict[Principal, Session] = {}

    def get(self, principal: Principal) -> Session:
        if principal not in self._sessions:
            self._sessions[principal] = Session(principal=principal)
        return self._sessions[principal]

    def reset(self, principal: Principal) -> None:
        self._sessions.pop(principal, None)

    def reset_all(self) -> None:
        self._sessions.clear()
