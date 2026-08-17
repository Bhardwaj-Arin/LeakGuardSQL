"""Exact linear-reconstruction detector + structural leakage rules
(paper Sec 6, implementation plan Phase 3/4).

Core test (Definition "Linear reconstructibility"): a protected cell x_j is
reconstructible from the accumulated constraint matrix A iff e_j lies in
rowspan(A). We compute this via exact rational row reduction (SymPy),
never floating point, so the security decision never depends on numerical
tolerance.

Implementation note on efficiency: rather than testing "append e_j, does
rank increase?" once per candidate column (Sec 6 of the plan), we compute
the reduced row-echelon form of A once and read off every column whose
RREF row has exactly one nonzero entry -- that column's basis vector is in
rowspan(A) by construction of RREF. This gives the exact same isolated set
in a single elimination pass.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence, Set

from sympy import Matrix, Rational

from .constraints import ConstraintRow, ProtectedCell


def _build_matrix(rows: Sequence[ConstraintRow], cells: List[ProtectedCell]) -> Matrix:
    idx = {c: i for i, c in enumerate(cells)}
    data = []
    for r in rows:
        row = [Rational(0)] * len(cells)
        for c, v in r.coeffs.items():
            row[idx[c]] = Rational(v)
        data.append(row)
    if not data:
        return Matrix(0, len(cells), [])
    return Matrix(data)


def isolated_cells(rows: Sequence[ConstraintRow], cells: List[ProtectedCell]) -> Set[ProtectedCell]:
    """Return the set of protected cells x_j such that e_j in rowspan(A),
    where A is built from `rows` over the column ordering `cells`."""
    if not rows or not cells:
        return set()
    M = _build_matrix(rows, cells)
    if M.rows == 0 or M.cols == 0:
        return set()
    rref, _ = M.rref()
    isolated: Set[ProtectedCell] = set()
    for i in range(rref.rows):
        row = rref.row(i)
        nz = [j for j in range(row.cols) if row[j] != 0]
        if len(nz) == 1:
            isolated.add(cells[nz[0]])
    return isolated


@dataclass
class LeakageVerdict:
    leaked: bool
    reason: str
    newly_reconstructible: List[ProtectedCell]
    rank_before: int
    rank_after: int


def exact_linear_leak(
    committed_rows: Sequence[ConstraintRow],
    candidate_rows: Sequence[ConstraintRow],
    known_cells: List[ProtectedCell],
) -> LeakageVerdict:
    """Algorithm 1's ExactLinearLeak: tentatively extend the committed
    session state with the candidate rows and test for newly isolated
    protected cells."""

    before_cells = list(known_cells)
    before_isolated = isolated_cells(committed_rows, before_cells)

    tentative_rows = list(committed_rows) + list(candidate_rows)
    after_cells = list(known_cells)
    for r in candidate_rows:
        for c in r.coeffs:
            if c not in after_cells:
                after_cells.append(c)

    after_isolated = isolated_cells(tentative_rows, after_cells)
    newly = sorted(after_isolated - before_isolated, key=repr)

    rank_before = Matrix(_build_matrix(committed_rows, before_cells)).rank() if committed_rows else 0
    rank_after = Matrix(_build_matrix(tentative_rows, after_cells)).rank() if tentative_rows else 0

    if newly:
        return LeakageVerdict(
            leaked=True,
            reason="exact_linear_reconstruction",
            newly_reconstructible=newly,
            rank_before=rank_before,
            rank_after=rank_after,
        )
    return LeakageVerdict(
        leaked=False, reason="", newly_reconstructible=[], rank_before=rank_before, rank_after=rank_after
    )


def structural_leak(
    candidate_rows: Sequence[ConstraintRow],
    min_cohort: int,
) -> LeakageVerdict:
    """Minimum-cohort / singleton-group structural rule (Sec 6.4), applied
    independently of the linear test -- catches small-cohort groups even
    when policy demands a cohort floor stricter than exact isolation would
    require (e.g. min_cohort=5 but rank-isolation only fires at cohort=1)."""

    offending: List[ProtectedCell] = []
    for row in candidate_rows:
        if row.cohort_size < min_cohort:
            offending.extend(row.coeffs.keys())
    if offending:
        return LeakageVerdict(
            leaked=True,
            reason=f"min_cohort_violation(<{min_cohort})",
            newly_reconstructible=offending,
            rank_before=-1,
            rank_after=-1,
        )
    return LeakageVerdict(leaked=False, reason="", newly_reconstructible=[], rank_before=-1, rank_after=-1)


def symmetric_difference_flag(
    candidate_supports: List[Set],
    prior_supports: List[Set],
    max_diff: int,
) -> bool:
    """Small symmetric-difference heuristic (Sec 6.4) -- flags near-complement
    pairs even outside the exact solver's coverage. Used only as an
    auxiliary signal in the pairwise-differencing baseline for comparison;
    the full LeakGuard defense relies on the exact row-space test above."""
    for cs in candidate_supports:
        for ps in prior_supports:
            if len(cs.symmetric_difference(ps)) <= max_diff:
                return True
    return False
