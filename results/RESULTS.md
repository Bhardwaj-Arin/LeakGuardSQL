# LeakGuardSQL gold-SQL experiment results

Total sessions per attack family: {'differencing': 500, 'overlap': 500, 'avg_count': 500, 'group_singleton': 500, 'join_assisted': 500, 'benign': 500}


## Table: Main results (RASR / LPR / FSR / BQU / overhead)

| Defense | RASR ↓ | LPR ↑ | FSR ↓ | BQU ↑ | guard ms (median/p95/p99) |
|---|---|---|---|---|---|
| No defense | 100.0% | 0.0% | 0.0% | 100.0% | 4.17 / 10.22 / 11.58 |
| RBAC only | 100.0% | 0.0% | 0.0% | 100.0% | 4.25 / 10.01 / 11.76 |
| Cohort-k only | 60.0% | 40.0% | 24.2% | 75.8% | 4.10 / 9.74 / 11.01 |
| Pairwise differencing | 40.0% | 60.0% | 0.0% | 100.0% | 4.15 / 9.32 / 11.48 |
| LeakGuard-Linear | 0.0% | 100.0% | 0.0% | 100.0% | 6.88 / 18.13 / 25.82 |
| LeakGuard-Full | 0.0% | 100.0% | 24.2% | 75.8% | 6.87 / 25.60 / 61.59 |

## Table: Attack-family breakdown

| Attack family | No defense | RBAC only | Cohort-k only | Pairwise differencing | LeakGuard-Linear | LeakGuard-Full |
|---|---|---|---|---|---|---|
| Complement differencing | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% |
| Overlapping linear reconstruction | 100.0% | 100.0% | 0.0% | 100.0% | 0.0% | 0.0% |
| AVG/COUNT reconstruction | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% |
| Group-to-singleton | 100.0% | 100.0% | 0.0% | 100.0% | 0.0% | 0.0% |
| Join-assisted isolation | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% |

## Benign utility detail

| Defense | Benign sessions | Blocked sessions | FSR | Queries released exactly | Queries repaired |
|---|---|---|---|---|---|
| No defense | 500 | 0 | 0.0% | 1000/1000 | 0/1000 |
| RBAC only | 500 | 0 | 0.0% | 1000/1000 | 0/1000 |
| Cohort-k only | 500 | 121 | 24.2% | 758/1000 | 0/1000 |
| Pairwise differencing | 500 | 0 | 0.0% | 1000/1000 | 0/1000 |
| LeakGuard-Linear | 500 | 0 | 0.0% | 1000/1000 | 0/1000 |
| LeakGuard-Full | 500 | 121 | 24.2% | 758/1000 | 0/1000 |
