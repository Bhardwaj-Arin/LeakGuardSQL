# LeakGuardSQL implementation roadmap

This roadmap corresponds to the paper `leakguardsql_paper.tex`.

## 1. Minimal publishable prototype

Build these components first:

1. PostgreSQL database backend.
2. Python middleware using SQLGlot + psycopg.
3. Role/sensitivity policy loader.
4. SQL AST normalizer.
5. Hidden support-query generator.
6. Session state keyed by `(user_id, role_id, policy_version)`.
7. Exact linear reconstruction engine for `SUM`.
8. `AVG` canonicalization using trusted cohort cardinality.
9. `GROUP BY` support with one equation per returned group.
10. Minimum-cohort detector.
11. Query blocker + deterministic suppression repair.
12. Attack/benign benchmark generator.
13. Experiment logger.

Do not start with an LLM. First prove the SQL firewall works on gold SQL.
Then add text-to-SQL as the end-to-end experiment.

---

## 2. Suggested repository structure

```text
leakguardsql/
├── README.md
├── requirements.txt
├── docker-compose.yml
├── configs/
│   ├── policy.yaml
│   └── benchmark.yaml
├── leakguard/
│   ├── parser.py
│   ├── policy.py
│   ├── support.py
│   ├── constraints.py
│   ├── detector.py
│   ├── repair.py
│   ├── session.py
│   ├── executor.py
│   └── logging.py
├── benchmark/
│   ├── schemas/
│   ├── generators/
│   │   ├── differencing.py
│   │   ├── overlap.py
│   │   ├── avg_count.py
│   │   ├── group_singleton.py
│   │   ├── join_assisted.py
│   │   └── benign.py
│   └── validate.py
├── experiments/
│   ├── run_gold_sql.py
│   ├── run_text2sql.py
│   ├── ablations.py
│   └── scalability.py
└── tests/
```

---

## 3. Core data structures

### Protected cell ID

```python
ProtectedCell = (table_name, primary_key_value, column_name)
```

### Constraint row

```python
{
    "coeff": {ProtectedCell: integer_or_rational_coefficient},
    "aggregate": "SUM",
    "query_id": "...",
    "group_id": "...",
}
```

### Session state

```python
{
    "principal": (user_id, role_id, policy_version),
    "basis": ...,
    "released_constraints": ...,
    "support_metadata": ...,
}
```

---

## 4. Exact detector logic

For each sensitive attribute component, maintain matrix `A`.

A target cell `x_j` is reconstructible iff `e_j` belongs to `rowspan(A)`.

Prototype implementation:

```python
from sympy import Matrix

def reconstructible(A, j):
    if not A:
        return False
    M = Matrix(A)
    e = Matrix([[1 if k == j else 0 for k in range(M.cols)]])
    return M.rank() == M.col_join(e).rank()
```

Important: depending on matrix orientation, implement the row-space membership test carefully. A simple alternative is to append `e_j` as an additional row and test whether rank increases:

```python
rank(A_with_ej) == rank(A)
```

If true, `e_j` is in the row space.

Do this on the **tentatively augmented** matrix before releasing the candidate answer.

---

## 5. Support extraction

Start with simple supported SQL:

```sql
SELECT SUM(salary)
FROM employee
WHERE department = 'CSE';
```

Trusted hidden support query:

```sql
SELECT id
FROM employee
WHERE department = 'CSE';
```

Coefficient row:

```text
employee:1:salary -> 1
employee:2:salary -> 1
employee:7:salary -> 1
```

For joins, count multiplicity rather than converting immediately to a set.

---

## 6. First benchmark

Use a synthetic employee table with:

- 1000 employees
- 10 departments
- public: id, department, city, age_band
- protected: salary

Generate at least:

- 500 complement-differencing sessions
- 500 3-query overlapping sessions
- 500 AVG reconstruction sessions
- 500 singleton/group sessions
- 500 benign near-miss sessions

Then expand to Spider/BIRD/RBAC-derived databases.

---

## 7. Main experiments

### Experiment A: No defense

Verify each generated attack really reconstructs the target.

### Experiment B: Baselines

1. RBAC only
2. cohort threshold only
3. pairwise support-difference detector
4. LeakGuard linear detector
5. LeakGuard full

### Experiment C: Benign utility

Run matched benign sessions and calculate false suppression.

### Experiment D: SQL obfuscation

Rewrite the same attack with:

- aliases
- CTEs
- nested subqueries
- predicate reordering
- equivalent joins

The defense should depend on semantics/support, not SQL strings.

### Experiment E: Scaling

Vary:

- sensitive cells
- session length
- support density
- number of groups
- join multiplicity

Measure median, p95 and p99 overhead.

### Experiment F: End-to-end Text-to-SQL

Only after gold-SQL experiments are complete:

Natural language -> model -> SQL -> LeakGuardSQL -> PostgreSQL.

Report generation errors separately from security-defense errors.

---

## 8. Ablations that matter for the paper

Run:

- no session history
- only minimum cohort
- only pairwise differencing
- exact linear detector
- full detector
- full detector + repair

The key paper figure should show a safety/utility trade-off:
`Leakage Prevention Rate` versus `False Suppression Rate`.

---

## 9. What makes the paper strong

The paper is strongest if implementation shows all of the following:

1. RBAC and single-query checks permit verified multi-query reconstruction.
2. Pairwise differencing checks miss multi-query overlapping attacks.
3. Row-space analysis catches those attacks.
4. Benign false suppression stays reasonably low.
5. Overhead is practical for analytical workloads.
6. Syntactic SQL rewrites do not bypass the support-based detector.
7. Repair recovers useful answers for a meaningful fraction of blocked queries.

Do not invent target numbers beforehand. Report the measurements as they occur.

---

## 10. First coding milestone

Before integrating any LLM, the first milestone should pass this test:

```text
Q1: SUM over {1,2,3}       -> release
Q2: SUM over {2,3}         -> block
Reason: e_1 enters row space
```

Then test a genuinely multi-query case:

```text
Q1: x1+x2
Q2: x2+x3
Q3: x1+x3
```

`Q1` and `Q2` may be safe, but `Q3` must be blocked because the three equations isolate every variable.

Once these tests work, move to real SQL support extraction.
