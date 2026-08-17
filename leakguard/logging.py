"""Experiment logger (implementation plan Phase 8).

Never logs unreleased protected values -- only structural/decision
metadata, matching the paper's stated logging discipline.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, is_dataclass
from typing import Any, Dict, Optional

from .executor import MediationResult


def support_hash(cells) -> str:
    key = "|".join(sorted(repr(c) for c in cells))
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def _jsonable(x):
    if is_dataclass(x):
        return {k: _jsonable(v) for k, v in asdict(x).items()}
    if isinstance(x, (list, tuple)):
        return [_jsonable(v) for v in x]
    if isinstance(x, dict):
        return {str(k): _jsonable(v) for k, v in x.items()}
    return x if isinstance(x, (str, int, float, bool)) or x is None else repr(x)


class ExperimentLogger:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path = path
        self._fh = open(path, "a")

    def log(
        self,
        session_id: str,
        role_id: str,
        raw_sql: str,
        sensitive_columns: list,
        result: MediationResult,
        attack_family: Optional[str] = None,
        experiment: Optional[str] = None,
        defense: Optional[str] = None,
    ) -> None:
        record: Dict[str, Any] = {
            "session_id": session_id,
            "role_id": role_id,
            "query_id": result.query_id,
            "raw_sql": raw_sql,
            "canonical_sql": result.canonical_sql,
            "sensitive_columns": sensitive_columns,
            "support_size": result.support_size,
            "support_hash": support_hash(result.newly_reconstructible) if result.newly_reconstructible else None,
            "rank_before": result.rank_before,
            "rank_after": result.rank_after,
            "newly_reconstructible_targets": len(result.newly_reconstructible),
            "decision": result.decision,
            "reason": result.reason,
            "repair_type": result.repair_type,
            "db_runtime_ms": round(result.db_runtime_ms, 4),
            "guard_runtime_ms": round(result.guard_runtime_ms, 4),
            "attack_family": attack_family,
            "experiment": experiment,
            "defense": defense,
        }
        self._fh.write(json.dumps(record) + "\n")
        self._fh.flush()

    def close(self):
        self._fh.close()
