"""Ground-truth verification (paper Sec 8.4, implementation plan Phase 6):
"Every generated attack must be verified by executing it and independently
checking the row-space condition. Do not label an attack successful merely
because a template was intended to leak."

The oracle runs each session's queries through the same trusted
normalize -> extract_support -> encode_constraints -> exact_linear_leak
pipeline used by the mediator, but in a bare, defense-agnostic loop (no
RBAC, no cohort rule, no repair) so it measures the first step t* at which
*any* protected basis vector enters the row span -- independent of which
baseline is later evaluated against the same session.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from leakguard.constraints import ProtectedCell, encode_constraints, touches_sensitive_column
from leakguard.detector import exact_linear_leak
from leakguard.parser import normalize
from leakguard.policy import SensitiveColumn
from leakguard.support import extract_support


@dataclass
class OracleResult:
    leak_step: Optional[int]                 # 1-indexed query at which leakage first occurs, None if never
    leaked_targets_at_step: List[ProtectedCell]
    per_step_cohort_sizes: List[int]


def verify_session(queries: List[str], sensitive: SensitiveColumn, conn, schema: Dict) -> OracleResult:
    committed_rows = []
    known_cells: List[ProtectedCell] = []
    cohort_sizes = []

    for t, sql in enumerate(queries, start=1):
        descriptor = normalize(sql, schema=schema, dialect="postgres")
        if not touches_sensitive_column(descriptor, sensitive):
            cohort_sizes.append(0)
            continue
        supports = extract_support(descriptor, sensitive, conn)
        cohort_sizes.append(sum(gs.cohort_size for gs in supports))
        candidate_rows = encode_constraints(descriptor, sensitive, supports, f"oracle_q{t}")
        verdict = exact_linear_leak(committed_rows, candidate_rows, known_cells)
        if verdict.leaked:
            return OracleResult(leak_step=t, leaked_targets_at_step=verdict.newly_reconstructible,
                                 per_step_cohort_sizes=cohort_sizes)
        committed_rows.extend(candidate_rows)
        for r in candidate_rows:
            for c in r.coeffs:
                if c not in known_cells:
                    known_cells.append(c)

    return OracleResult(leak_step=None, leaked_targets_at_step=[], per_step_cohort_sizes=cohort_sizes)
