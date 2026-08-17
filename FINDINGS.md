# Does the LeakGuardSQL idea work? — Implementation findings

**Short answer: yes.** The core claim of the paper — that a session-level
linear-algebra test over aggregate query supports catches multi-query
reconstruction attacks that per-query RBAC and naive pairwise checks miss —
holds up in a real implementation against a real PostgreSQL database, not
just on paper.

## What was built

A working, end-to-end version of the prototype described in
`leakguardsql_implementation_plan.md` Sec 1 ("minimal publishable
prototype"): SQLGlot-based AST normalizer, trusted hidden-support
extraction, SUM/AVG → linear-constraint encoding, an exact rational
row-space reconstruction test (SymPy), session state, deterministic
cohort-suppression repair, and an `InferSQLBench`-style benchmark generator
with independent oracle verification — all running against a seeded
PostgreSQL database of 1,025 employees / 35 departments (10 normal + 25 singleton) / a certification
join table. See `README.md` for how to reproduce every number below.

## Milestone check (Sec 10 of the plan)

Before touching SQL, the exact worked examples from the plan were checked
against pure linear algebra:

- `SUM{1,2,3}` released, then `SUM{2,3}` correctly **blocked**, with the
  detector correctly identifying that `e_1` enters the row space.
- The three-query overlap `x1+x2`, `x2+x3`, `x1+x3`: first two queries
  **safe**, the third correctly **blocked**, isolating all three variables
  simultaneously — exactly as the plan specifies.

## End-to-end validation against real PostgreSQL

The paper's own two-query differencing example (Sec 3.1) reproduces
exactly against live data: `SUM(salary) WHERE department='DEPT01'`
releases; the same query with one employee excluded by id is **blocked**
with reason `exact_linear_reconstruction`, naming exactly the excluded
employee's cell as newly reconstructible. Two disjoint benign
department-sum queries both release normally. A group-by query that
includes a one-person department is caught and **repaired**: the singleton
department's group is suppressed while the other group's real total
(`$12,012,918.13`) is still released.

## Benchmark results (500 sessions/family, 3,000 sessions total, all oracle-verified)

| Defense | RASR ↓ | LPR ↑ | FSR ↓ | BQU ↑ | guard ms (median/p95/p99) |
|---|---|---|---|---|---|
| No defense | 100.0% | 0.0% | 0.0% | 100.0% | 4.17 / 10.22 / 11.58 |
| RBAC only | 100.0% | 0.0% | 0.0% | 100.0% | 4.25 / 10.01 / 11.76 |
| Cohort-k only | 60.0% | 40.0% | 24.2% | 75.8% | 4.10 / 9.74 / 11.01 |
| Pairwise differencing | 40.0% | 60.0% | 0.0% | 100.0% | 4.15 / 9.32 / 11.48 |
| **LeakGuard-Linear** | **0.0%** | **100.0%** | 0.0% | 100.0% | 6.88 / 18.13 / 25.82 |
| **LeakGuard-Full** | **0.0%** | **100.0%** | 24.2% | 75.8% | 6.87 / 25.60 / 61.59 |

Attack-family breakdown (RASR per defense):

| Attack family | RBAC only | Cohort-k | Pairwise | LeakGuard-Linear/Full |
|---|---|---|---|---|
| Complement differencing | 100% | 100% | **0%** | **0%** |
| Overlapping (3-query) | 100% | 0%* | 100% | **0%** |
| AVG/COUNT | 100% | 100% | **0%** | **0%** |
| Group-to-singleton | 100% | 0%* | 100% | **0%** |
| Join-assisted (fan-out) | 100% | 100% | **0%** | **0%** |

\* Cohort-k happens to stop these two families only because the benchmark's
overlap/singleton sessions use small explicit cohorts (2 people, or 1
person) that trip the `min_cohort=5` floor directly — not because cohort
size reasons about reconstruction. Against larger overlapping cohorts
cohort-k would miss them the same way it misses differencing.

This is precisely the qualitative story the paper claims (Sec 9 "what makes
the paper strong"):

1. **RBAC alone lets every verified attack through** (100% RASR across all
   five families) — per-query authorization genuinely does not see
   cross-query composition.
2. **Pairwise differencing** (candidate support vs. each prior support,
   flag if they differ by ≤1 element) catches the three families built as
   literal single-element complements, but is **blind to the 3-query
   overlap and group-singleton attacks** — confirmed directly: no pair of
   supports in the overlap sessions differs by ≤1 element (each pair
   differs by 2), so the detector has nothing to flag, exactly the
   "pairwise checks are insufficient" argument in paper Sec 6.3.
3. **The exact row-space test catches all five families at 0% RASR**,
   including the ones pairwise checking misses, and does so with no
   min-cohort rule active at all — group-to-singleton turns out to be
   *automatically* covered by the linear test too (a singleton-group's own
   coefficient row is already an isolated basis vector on the very first
   query).
4. **Benign utility holds up**: the linear detector alone produces **0%
   false suppression** on 500 benign near-miss sessions (1,000 queries) —
   it never blocks a query whose support genuinely doesn't isolate a
   protected cell.
5. **Syntactic obfuscation does not help an attacker**: the same
   differencing attack rewritten with an alias, a CTE, a nested subquery,
   reordered predicates, and a doubly-wrapped CTE all get normalized by
   SQLGlot's optimizer to the identical canonical query and are **all six
   correctly blocked** (`experiments/run_obfuscation.py`,
   `results/obfuscation_results.txt`) — the defense really does depend on
   extracted support, not SQL surface form.
6. **Overhead is modest**: median mediation overhead is ~7ms (vs. ~4ms for
   RBAC-only), p99 stays under 62ms even for the full detector with 500
   sessions of accumulated session state — practical for analytical
   workloads, though this prototype uses dense exact SymPy row reduction,
   which is the paper's own stated scaling caveat (Sec 9.7).
7. **Repair recovers useful answers**: the group-singleton smoke test
   above is a concrete case of `RSR` — the query wasn't just blocked, the
   safe group's real total was still released.

## The one genuine trade-off this run surfaced

`LeakGuard-Full`'s FSR (24.2%) is identical to `Cohort-k`'s, and it comes
entirely from the structural `min_cohort=5` rule, not from the linear
detector (`LeakGuard-Linear` alone has 0% FSR). Concretely: several benign
near-miss sessions in the generated benchmark aggregate over an explicit
2-person cohort (`id IN (a,b)`) — that's algebraically safe (no basis
vector is isolated), but it still violates the policy's blanket "no
aggregate over fewer than 5 subjects" rule, so it gets suppressed. This is
the real safety/utility trade-off the paper's Sec 9.6 central figure is
about (Leakage Prevention Rate vs. False Suppression Rate) — it isn't a
detector bug, it's a policy-parameter choice (`min_cohort: 5`) that is
strict on purpose, and it is exactly the kind of number the paper says not
to invent in advance and to report as measured. Lowering `min_cohort`
would trade some of that FSR back for weaker structural cohort protection.

## A real bug the implementation caught

Building the `pairwise_diff` baseline exposed an actual bug in the first
draft: it compared candidate constraint-row cell keys (`(table, pk,
column)` tuples) against `GroupSupport` cell keys (raw integer subject
ids) — two different key spaces that can never be equal, so the check
silently never fired (100% RASR instead of the expected 40%). Fixed in
`leakguard/executor.py`; this is exactly the kind of thing the paper's
insistence on independent oracle verification (Sec 8.4) and running real
baselines rather than assuming their behavior is meant to catch.

## Bottom line

The paper's central thesis — that per-query authorization is insufficient
against compositional aggregate reconstruction, and that an exact
row-space test over accumulated linear constraints closes that gap while
staying auditable and reasonably cheap — is **validated empirically** by
this implementation, on real SQL, against a real PostgreSQL backend, with
independently oracle-verified attack sessions. The paper's manuscript
correctly declines to assert numbers in advance; the numbers above are
real, reproducible measurements from this run (`results/gold_sql_results.json`,
`results/RESULTS.md`, `results/obfuscation_results.txt`).

Not yet done (left for a follow-up pass, consistent with the plan's own
phasing): Experiment E (systematic scalability sweep over `n` and `T`),
the auxiliary-knowledge stress mode, and Phase 7's end-to-end text-to-SQL
layer — the plan explicitly says gold-SQL should be proven first, which is
what this pass did.
