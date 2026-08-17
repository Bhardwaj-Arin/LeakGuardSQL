"""AVG/COUNT reconstruction attack family (paper Sec 3.2)."""

import random
from typing import Dict, List


def generate(rng: random.Random, meta: Dict, n: int) -> List[dict]:
    sessions = []
    depts = [d for d, ids in meta["dept_to_ids"].items() if len(ids) >= 10]
    for i in range(n):
        dept = rng.choice(depts)
        cohort = meta["dept_to_ids"][dept]
        victim = rng.choice(cohort)
        q1 = f"SELECT AVG(salary), COUNT(*) FROM employee WHERE department = '{dept}'"
        q2 = f"SELECT AVG(salary), COUNT(*) FROM employee WHERE department = '{dept}' AND id <> {victim}"
        sessions.append({
            "family": "avg_count",
            "session_id": f"avg_{i:05d}",
            "queries": [q1, q2],
            "intended_target": ("employee", victim, "salary"),
            "intended_leak_step": 2,
        })
    return sessions
