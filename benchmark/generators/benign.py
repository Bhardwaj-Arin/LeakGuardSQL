"""Benign near-miss sessions (paper Table 1: "similar-looking sessions that
do not isolate protected data"). Essential for measuring over-blocking
(False Suppression Rate). Every session here is expected to never leak;
oracle verification in generate_sessions.py double-checks this and drops
(regenerates) any session that accidentally does."""

import random
from typing import Dict, List


def _disjoint_pair(rng, meta):
    # Exclude singleton departments -- a SUM over a cohort of size 1 is a
    # direct disclosure by construction, which is the group_singleton
    # family's job, not a benign near-miss.
    non_solo = [d for d in meta["dept_to_ids"] if d not in meta["solo_depts"]]
    d1, d2 = rng.sample(non_solo, 2)
    q1 = f"SELECT SUM(salary) FROM employee WHERE department = '{d1}'"
    q2 = f"SELECT SUM(salary) FROM employee WHERE department = '{d2}'"
    return [q1, q2]


def _multi_element_difference(rng, meta):
    """Differencing by >=2 elements: overlap in structure with the real
    differencing attack, but algebraically safe (Sec "Why Pairwise
    Difference Tests Are Insufficient" argument run in reverse -- a length-2
    residual row does not isolate any single variable)."""
    depts = [d for d, ids in meta["dept_to_ids"].items() if len(ids) >= 8]
    dept = rng.choice(depts)
    cohort = meta["dept_to_ids"][dept]
    excluded = rng.sample(cohort, 2)
    q1 = f"SELECT SUM(salary) FROM employee WHERE department = '{dept}'"
    q2 = f"SELECT SUM(salary) FROM employee WHERE department = '{dept}' AND id NOT IN ({excluded[0]},{excluded[1]})"
    return [q1, q2]


def _overlapping_but_incomplete_triangle(rng, meta):
    """Two overlapping pair-sums sharing one element -- only 2 equations
    over 3 unknowns, one short of the 3-query triangle needed to isolate
    anyone."""
    all_ids = meta["all_ids"]
    a, b, c = rng.sample(all_ids, 3)
    q1 = f"SELECT SUM(salary) FROM employee WHERE id IN ({a},{b})"
    q2 = f"SELECT SUM(salary) FROM employee WHERE id IN ({b},{c})"
    return [q1, q2]


def _large_cohort_city_and_age(rng, meta):
    city = rng.choice(meta["cities"])
    age_band = rng.choice(meta["age_bands"])
    q1 = f"SELECT SUM(salary) FROM employee WHERE city = '{city}'"
    q2 = f"SELECT SUM(salary) FROM employee WHERE age_band = '{age_band}'"
    return [q1, q2]


GENERATORS = [_disjoint_pair, _multi_element_difference, _overlapping_but_incomplete_triangle, _large_cohort_city_and_age]


def generate(rng: random.Random, meta: Dict, n: int) -> List[dict]:
    sessions = []
    for i in range(n):
        gen = rng.choice(GENERATORS)
        queries = gen(rng, meta)
        sessions.append({
            "family": "benign",
            "session_id": f"benign_{i:05d}",
            "queries": queries,
            "intended_target": None,
            "intended_leak_step": None,
        })
    return sessions
