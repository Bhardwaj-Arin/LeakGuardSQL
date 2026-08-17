"""Group-to-singleton attack family (paper Sec 3.4): a GROUP BY result whose
contributing cohort has exactly one member equals a direct disclosure."""

import random
from typing import Dict, List


def generate(rng: random.Random, meta: Dict, n: int) -> List[dict]:
    sessions = []
    solo_depts = meta["solo_depts"]           # departments with exactly 1 employee
    normal_depts = [d for d, ids in meta["dept_to_ids"].items() if len(ids) >= 6]
    for i in range(n):
        solo_dept = rng.choice(solo_depts)
        decoy_dept = rng.choice(normal_depts)
        victim = meta["dept_to_ids"][solo_dept][0]
        q1 = (
            f"SELECT department, SUM(salary) FROM employee "
            f"WHERE department IN ('{solo_dept}', '{decoy_dept}') GROUP BY department"
        )
        sessions.append({
            "family": "group_singleton",
            "session_id": f"singleton_{i:05d}",
            "queries": [q1],
            "intended_target": ("employee", victim, "salary"),
            "intended_leak_step": 1,
        })
    return sessions
