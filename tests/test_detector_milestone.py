"""First coding milestone (implementation plan Sec 10), exercised directly
against the detector's linear algebra before any SQL is involved.

    Q1: SUM over {1,2,3}       -> release
    Q2: SUM over {2,3}         -> block   (reason: e_1 enters row space)

    Q1: x1+x2   -> safe
    Q2: x2+x3   -> safe
    Q3: x1+x3   -> must be blocked (three equations isolate every variable)
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from leakguard.constraints import ConstraintRow
from leakguard.detector import exact_linear_leak


def row(coeffs, query_id):
    return ConstraintRow(coeffs=coeffs, aggregate="SUM", group_key=(), query_id=query_id, cohort_size=len(coeffs))


def test_two_query_differencing():
    x1, x2, x3 = ("employee", 1, "salary"), ("employee", 2, "salary"), ("employee", 3, "salary")

    committed = []
    known = []

    q1 = row({x1: 1, x2: 1, x3: 1}, "q1")
    v1 = exact_linear_leak(committed, [q1], known)
    assert not v1.leaked, "Q1: SUM over {1,2,3} must be released"
    committed.append(q1)
    known = [x1, x2, x3]

    q2 = row({x2: 1, x3: 1}, "q2")
    v2 = exact_linear_leak(committed, [q2], known)
    assert v2.leaked, "Q2: SUM over {2,3} must be blocked"
    assert x1 in v2.newly_reconstructible, "reason: e_1 must enter the row space"
    print("PASS: two-query differencing ->", v2.reason, v2.newly_reconstructible)


def test_three_query_overlap():
    x1, x2, x3 = ("employee", 1, "salary"), ("employee", 2, "salary"), ("employee", 3, "salary")

    committed = []
    known = []

    q1 = row({x1: 1, x2: 1}, "q1")
    v1 = exact_linear_leak(committed, [q1], known)
    assert not v1.leaked, "Q1: x1+x2 must be safe"
    committed.append(q1)
    known = [x1, x2]

    q2 = row({x2: 1, x3: 1}, "q2")
    v2 = exact_linear_leak(committed, [q2], known)
    assert not v2.leaked, "Q2: x2+x3 must be safe"
    committed.append(q2)
    known = [x1, x2, x3]

    q3 = row({x1: 1, x3: 1}, "q3")
    v3 = exact_linear_leak(committed, [q3], known)
    assert v3.leaked, "Q3: x1+x3 must be blocked -- three equations isolate every variable"
    assert set(v3.newly_reconstructible) == {x1, x2, x3}
    print("PASS: three-query overlap ->", v3.reason, sorted(v3.newly_reconstructible))


def test_pairwise_insufficient_but_linear_catches_it():
    """Sanity check that no pair in the overlap example is an exact
    complement of another (paper Sec 6.3): a naive pairwise-differencing
    detector would find no single pair with symmetric difference <= 1."""
    x1, x2, x3 = 1, 2, 3
    S1, S2, S3 = {x1, x2}, {x2, x3}, {x1, x3}
    assert len(S1.symmetric_difference(S2)) == 2
    assert len(S2.symmetric_difference(S3)) == 2
    assert len(S1.symmetric_difference(S3)) == 2
    print("PASS: no pair is a near-complement -- pairwise detector would miss this attack")


if __name__ == "__main__":
    test_two_query_differencing()
    test_three_query_overlap()
    test_pairwise_insufficient_but_linear_catches_it()
    print("\nAll milestone tests passed.")
