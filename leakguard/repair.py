"""Deterministic query repair (paper Sec 7, implementation plan Phase 5).

The first implementation prioritizes deterministic, rule-based repairs so
utility loss is measurable and the safety decision stays auditable:

1. Cohort suppression: drop output groups whose cohort is below the policy
   floor (equivalent to adding ``HAVING COUNT(*) >= k``).
2. Block: when suppression cannot help (a scalar aggregate's own cohort is
   too small, or the leak is an exact cross-query linear reconstruction),
   refuse the release with a standardized message.

LLM-based repair rewrites are explicitly out of scope for the security
path (Sec 7.5 / Phase 5 note): a nondeterministic component should not sit
on the enforcement boundary.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from .support import GroupSupport

SUPPRESSED = "<suppressed: cohort below policy minimum>"
BLOCKED = "<blocked: query would enable exact reconstruction of protected data>"


@dataclass
class RepairOutcome:
    status: str                 # "released" | "repaired" | "blocked"
    repair_type: Optional[str]
    surviving_supports: List[GroupSupport]
    suppressed_groups: List[GroupSupport]


def suppress_small_cohorts(supports: List[GroupSupport], min_cohort: int) -> RepairOutcome:
    survivors = [gs for gs in supports if gs.cohort_size >= min_cohort]
    suppressed = [gs for gs in supports if gs.cohort_size < min_cohort]

    if not suppressed:
        return RepairOutcome(status="released", repair_type=None, surviving_supports=survivors, suppressed_groups=[])

    is_grouped = len(supports) > 1 or (len(supports) == 1 and supports[0].group_key != ())
    if is_grouped and survivors:
        return RepairOutcome(
            status="repaired",
            repair_type="cohort_suppression",
            surviving_supports=survivors,
            suppressed_groups=suppressed,
        )
    # Scalar aggregate (single ungrouped group) below threshold, or every
    # group suppressed: nothing useful survives repair.
    return RepairOutcome(status="blocked", repair_type="cohort_suppression_exhausted",
                          surviving_supports=[], suppressed_groups=suppressed)


def block() -> RepairOutcome:
    return RepairOutcome(status="blocked", repair_type="blocked_exact_reconstruction",
                          surviving_supports=[], suppressed_groups=[])
