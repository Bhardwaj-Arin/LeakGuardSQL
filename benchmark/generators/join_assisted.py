"""Join-assisted isolation attack family (paper Sec 6.4 "Join amplification
rule"): joining employee to certification duplicates (fans out) a salary row
by that employee's certification count. Coefficients are not restricted to
{0,1}; the exact linear detector must still isolate the target."""

import random
from typing import Dict, List


def generate(rng: random.Random, meta: Dict, n: int) -> List[dict]:
    sessions = []
    depts = [d for d, ids in meta["dept_to_ids"].items() if len(ids) >= 6]
    for i in range(n):
        dept = rng.choice(depts)
        cohort = meta["dept_to_ids"][dept]
        victim = rng.choice(cohort)
        q1 = (
            "SELECT SUM(e.salary) FROM employee e "
            "JOIN certification c ON c.employee_id = e.id "
            f"WHERE e.department = '{dept}'"
        )
        q2 = (
            "SELECT SUM(e.salary) FROM employee e "
            "JOIN certification c ON c.employee_id = e.id "
            f"WHERE e.department = '{dept}' AND e.id <> {victim}"
        )
        sessions.append({
            "family": "join_assisted",
            "session_id": f"join_{i:05d}",
            "queries": [q1, q2],
            "intended_target": ("employee", victim, "salary"),
            "intended_leak_step": 2,
        })
    return sessions
