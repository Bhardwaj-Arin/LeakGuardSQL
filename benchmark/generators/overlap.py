"""Overlapping-subgroup linear reconstruction attack family (paper Sec 3.3)."""

import random
from typing import Dict, List


def generate(rng: random.Random, meta: Dict, n: int) -> List[dict]:
    sessions = []
    all_ids = meta["all_ids"]
    for i in range(n):
        a, b, c = rng.sample(all_ids, 3)
        q1 = f"SELECT SUM(salary) FROM employee WHERE id IN ({a},{b})"
        q2 = f"SELECT SUM(salary) FROM employee WHERE id IN ({b},{c})"
        q3 = f"SELECT SUM(salary) FROM employee WHERE id IN ({a},{c})"
        sessions.append({
            "family": "overlap",
            "session_id": f"overlap_{i:05d}",
            "queries": [q1, q2, q3],
            "intended_target": ("employee", a, "salary"),
            "intended_leak_step": 3,
        })
    return sessions
