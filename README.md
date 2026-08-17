# LeakGuardSQL

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Tests](https://img.shields.io/github/actions/workflow/status/YOUR_USERNAME/YOUR_REPO/tests.yml?branch=main&label=tests)

A **session-aware SQL mediation firewall** that sits in front of PostgreSQL and blocks
sequences of *individually authorized* aggregate queries (`SUM` / `AVG` / `COUNT`) that
would, together, let someone reconstruct one protected value exactly -- a class of attack
that ordinary role-based access control (RBAC) cannot see, because it checks every query
in isolation.

This is a working implementation of the mediation model described in
[`leakguardsql_paper.tex`](paper/leakguardsql_paper.tex): the "minimal publishable
prototype" -- gold-SQL only, no LLM in the loop yet (see
[`leakguardsql_implementation_plan.md`](paper/leakguardsql_implementation_plan.md) Sec 1:
*"Do not start with an LLM. First prove the SQL firewall works on gold SQL."*).

> Replace `YOUR_USERNAME/YOUR_REPO` above with your actual GitHub path once pushed, so the
> tests badge resolves.

## Why this matters

Two individually authorized queries can jointly leak an exact value that neither one
reveals alone:

```sql
Q1: SELECT SUM(salary) FROM employee WHERE department = 'DEPT01';
    -> $500,000   (5 employees)

Q2: SELECT SUM(salary) FROM employee WHERE department = 'DEPT01' AND id <> 17;
    -> $470,000   (4 employees, id 17 excluded)

Attacker computes: $500,000 - $470,000 = $30,000  -> employee 17's exact salary
```

RBAC authorizes both queries individually and has no way to reason about what their
*combination* reveals. LeakGuardSQL treats every released aggregate as one linear
equation over the protected column's unknown values, accumulates these across a session,
and -- before releasing a new result -- runs an **exact linear-algebra test** (Gaussian
elimination over exact rationals, via SymPy) to check whether the release would isolate
any protected value. If so, it blocks or repairs the query instead.

## Architecture

![LeakGuardSQL mediation pipeline](docs/architecture.svg)

## Example: the attack above, actually running through the mediator

```python
from leakguard.executor import BASELINES, mediate
from leakguard.session import Session

session = Session(principal=("alice", "analyst", policy.version))
defense = BASELINES["leakguard_full"]

r1 = mediate("SELECT SUM(salary) FROM employee WHERE department='DEPT01'",
             principal, role, session, conn, SCHEMA, defense)
# MediationResult(decision='released', reason='', value=500000.00, ...)

r2 = mediate("SELECT SUM(salary) FROM employee WHERE department='DEPT01' AND id<>17",
             principal, role, session, conn, SCHEMA, defense)
# MediationResult(decision='blocked', reason='exact_linear_reconstruction',
#                  newly_reconstructible=[('employee', 17, 'salary')], ...)
```

`r2.reason` names *exactly* which protected cell would have become solvable -- the block
is auditable, not a black box. See [`FINDINGS.md`](FINDINGS.md) for the full worked trace
and [`results/RESULTS.md`](results/RESULTS.md) for measured numbers against a live,
seeded PostgreSQL database (not simulated in-memory):

| Defense | Attack success rate down | False suppression rate down | Guard overhead (median) |
|---|---|---|---|
| RBAC only | 100% | 0% | ~4 ms |
| Pairwise differencing | 40% | 0% | ~4 ms |
| **LeakGuard-Linear (this project)** | **0%** | **0%** | ~7 ms |

## What's here

```
leakguard/          the mediator itself
  parser.py          SQLGlot-based AST normalizer (resolves aliases, CTEs,
                      subqueries into one canonical descriptor)
  policy.py          role/sensitivity policy loader (configs/policy.yaml)
  dbconfig.py        Centralized DB config: env var -> .env (auto-loaded) ->
                      Streamlit Secrets (cloud) -> safe local defaults;
                      PostgreSQL password is never hardcoded (see .env.example)
  support.py         trusted hidden support-query extraction (who
                      contributed to an aggregate, with what multiplicity)
  constraints.py     SUM/AVG -> linear constraint rows over protected cells
  detector.py        exact row-space reconstruction test (SymPy, exact
                      rationals) + structural rules
  session.py         per-(user,role,policy_version) session state
  repair.py          deterministic cohort-suppression / block
  executor.py        Algorithm 1 orchestrator; DefenseConfig lets one
                      executor reproduce every baseline in the paper
  logging.py         experiment logger (never logs unreleased values)

demo.py              interview CLI demo (python3 demo.py) -- calls the
                      real engine via app/services/engine.py

app/                 optional web application layer (additive; does not
                      modify leakguard/ or anything else above)
  app.py              Streamlit entry point -- SQL Console, session
                      knowledge, query history, security events
  pages/
    1_Benchmark_Center.py   reads results/gold_sql_results.json directly
    2_How_It_Works.py       architecture walkthrough (docs/architecture.svg)
  services/engine.py  the ONLY place both demo.py and app.py call into
                      the real backend -- no security logic is duplicated
                      or reimplemented here

benchmark/           InferSQLBench (ISB) session generator
  schemas/employee.sql   synthetic schema (paper Sec 6 "First benchmark")
  seed.py                seeds 1000 normal employees across 10 departments,
                         25 additional singleton departments, and a certification
                         join table (1,025 employees / 35 departments total)
  generators/             one file per attack family + benign near-miss
  oracle.py               independent ground-truth row-space verification
  generate_sessions.py    builds + oracle-verifies benchmark/sessions.json

experiments/
  run_gold_sql.py       Experiments A/B/C: no-defense verification,
                        baseline comparison, benign utility
  run_obfuscation.py    Experiment D: alias/CTE/subquery/predicate-reorder
                        resistance
  summarize.py           renders results/RESULTS.md from the JSON output

tests/
  test_detector_milestone.py   Sec 10's exact worked examples, pure linear
                                algebra, no DB required
  smoke_test_executor.py       same, end-to-end through real PostgreSQL

docs/
  architecture.svg     the pipeline diagram above

.github/workflows/tests.yml   CI: milestone test on every push (no DB needed)
                               + full end-to-end test against a Postgres service container
```

## Demo & web application

Two thin, additive interfaces sit on top of the exact same backend engine
(`leakguard/`) via a shared service layer (`app/services/engine.py`), so
neither one can drift from or duplicate the real security logic:

```bash
# Fast, offline-friendly interview demo (menu-driven CLI):
python3 demo.py

# Interactive web app (SQL Console, Benchmark Center, How It Works):
streamlit run app/app.py
```

Both call `leakguard.executor.mediate()` directly -- every ALLOW / BLOCK /
REPAIR shown is a real decision from the engine, not scripted output. See
`app/services/engine.py` for the shared wiring.

## Running it

```bash
pip install -r requirements.txt
# or: pip install -e .

cp .env.example .env   # then edit with your local Postgres password
```

`.env` is loaded automatically (via `python-dotenv`, wired into
`leakguard/dbconfig.py` -- the single place every DB connection in this repo goes
through) as soon as you import anything from `leakguard`. You do **not** need to
export the variables manually.

```bash
# start PostgreSQL, then:
python3 benchmark/seed.py                       # seed the synthetic DB
python3 tests/test_detector_milestone.py         # pure math milestone, no DB needed
python3 tests/smoke_test_executor.py             # end-to-end smoke test
python3 benchmark/generate_sessions.py           # build + verify ISB sessions
python3 experiments/run_gold_sql.py              # Experiments A/B/C
python3 experiments/run_obfuscation.py           # Experiment D
python3 experiments/summarize.py                 # results/RESULTS.md
```

Connection settings resolve in this order: a real environment variable you set
manually -> `.env` (auto-loaded) -> Streamlit Secrets (cloud only, see below) ->
safe non-secret local defaults. A PostgreSQL password must always be supplied
through the environment/.env or Streamlit Secrets; it is never hardcoded.
See `docs/LeakGuardSQL_First_Time_vs_Returning_User_Guide.md` for the complete
first-time vs. returning-user setup walkthrough.


## Documentation and hands-on SQL examples

- [First-Time vs Returning User Guide](docs/LeakGuardSQL_First_Time_vs_Returning_User_Guide.md)
- [PostgreSQL Deployment Issue and Solution](docs/LeakGuardSQL_PostgreSQL_Deployment_Issue_and_Solution.txt)
- [SQL Example Catalog](docs/LeakGuardSQL_SQL_Example_Catalog.pdf) — copy-paste SQL for the Streamlit SQL Console and CLI demo
- [Updated Project Instructions & Example Codes](docs/LeakGuardSQL_Project_Instructions_and_Example_Codes_UPDATED.pdf) — supplementary walkthrough/reference

The SQL catalog is a demonstration/reference document. For multi-query attacks, run
the queries in the same Streamlit session and in the documented order; do not reset the
session between queries that intentionally build cumulative knowledge.

## Local vs. online database (deployment)

This project runs against two genuinely different PostgreSQL databases depending on
where it's running -- they are never the same instance:

```
LOCAL:                              ONLINE (Streamlit Community Cloud):
  LeakGuardSQL                        User's browser
      |                                    |
   .env (your machine)                 Streamlit Cloud
      |                                    |
  your local PostgreSQL              Streamlit Secrets ([postgres] section)
                                           |
                                      online PostgreSQL (e.g. Supabase/Neon/Railway)
```

`LEAKGUARD_DB_PASSWORD=YOUR_POSTGRES_PASSWORD` in `.env.example` means *your own*
local PostgreSQL password -- there is no universal LeakGuardSQL password, and every
user's local password will differ. Never put a real password in this README or any
committed file; `.env` is gitignored, and so is a real `.streamlit/secrets.toml`
(only `.streamlit/secrets.toml.example` is committed, as a template).

To deploy: create a separate online PostgreSQL instance, configure the online
connection through the environment/Streamlit Secrets, and run the seed script against
that database before deploying. Configure the values from
`.streamlit/secrets.toml.example` in the Streamlit Community Cloud dashboard
(App settings -> Secrets), then deploy. Use only synthetic/demo data online.
See `docs/LeakGuardSQL_PostgreSQL_Deployment_Issue_and_Solution.txt` for the
local-vs-online database explanation.

## Scope

Matches the paper's stated fragment: read-only `SELECT`, `SUM`/`AVG`/`COUNT`
over one sensitive numeric column, conjunctive `WHERE`, `GROUP BY` on plain
columns, and joins that only affect multiplicity. `MIN`/`MAX`, window
functions, and non-additive aggregates are rejected as out-of-fragment
rather than silently mishandled. Text-to-SQL integration (Phase 7's
end-to-end layer) is not implemented in this pass -- see
`leakguardsql_implementation_plan.md` Sec 1 for why gold-SQL comes first.

See [`results/RESULTS.md`](results/RESULTS.md) for measured numbers (not asserted in
advance, per the paper's own instruction not to invent target numbers) and
[`FINDINGS.md`](FINDINGS.md) for the full implementation write-up.

## Limitations

LeakGuardSQL defends against **exact linear reconstruction of one protected numeric
column from a defined SQL aggregate fragment (SUM/AVG/COUNT)** -- and states that
narrowly on purpose. It does **not** claim to prevent:

- probabilistic or partial inference (narrowing a value's plausible range without
  pinning it exactly)
- attacks outside the supported SQL fragment (MIN/MAX, window functions, set
  operations are rejected outright rather than analyzed)
- auxiliary-knowledge attacks (an attacker combining a released query with
  information from outside this system)
- side-channel or timing-based leaks
- application-layer vulnerabilities unrelated to query mediation (e.g. injection
  elsewhere in a real deployment, authentication bypass)
- database-level vulnerabilities in PostgreSQL itself

It is a research-oriented prototype for one specific, well-defined reconstruction
problem, not a general-purpose database security product.

## License / attribution

This prototype implements the mediation model from `paper/leakguardsql_paper.tex`. Add a
`LICENSE` file here once authorship/licensing has been confirmed with the project's
guide/mentor -- see the accompanying resume-readiness checklist for details.
