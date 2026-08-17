# LeakGuardSQL — Streamlit SQL Examples & Defense Guide

## Purpose

This guide is the practical SQL-testing companion for the corrected LeakGuardSQL Streamlit application.

Use it **after the application has been installed and started**. It tells you:
- which Role to select;
- which Active Defense to select;
- which SQL to enter;
- whether the query is expected to PASS, BLOCK, DENY, or REPAIR;
- why the application gives that result;
- how to run multi-query examples correctly.

For installation and launching instructions, use the separate **LeakGuardSQL User Setup & Usage Guide**.

---

# QUICK START / HOW TO USE THIS GUIDE

Follow this order every time:

1. Start the Streamlit app:
   ```powershell
   streamlit run app\app.py
   ```
2. Open the SQL Console in your browser.
3. Select the required **Role**.
4. Select the required **Active Defense**.
5. Find the matching section in this guide.
6. Copy **one SQL example at a time** into the SQL Query box.
7. Click **Analyze & Run**.
8. Compare the actual result with the expected result and read the explanation.
9. For Q1 → Q2 attack examples, run Q1 first and Q2 second **in the same browser/session**.
10. When moving to an unrelated example, use a clean session when you want to avoid previous session knowledge affecting the demonstration.

---

# IMPORTANT SQL INPUT RULE

The current application accepts **one read-only SELECT statement per submission**.

Therefore:

```text
Correct:
Q1 → Analyze & Run
Q2 → Analyze & Run
Q3 → Analyze & Run
```

Do **not** paste multiple SELECT statements into the SQL box at once.

If multiple statements are pasted together, SQL validation can return:

```text
DENY
Only single read-only SELECT statements are supported.
```

That is a **SQL validation result**, not a Pairwise Differencing decision.

---

# GUIDE STRUCTURE

## PART A — ANALYST ROLE

Six Active Defense sections:

1. No defense
2. RBAC only
3. Cohort-k only
4. Pairwise differencing
5. LeakGuard-Linear
6. LeakGuard-Full

Each defense contains **two different examples**.

## PART B — ADMIN ROLE

Six Active Defense sections:

1. No defense
2. RBAC only
3. Cohort-k only
4. Pairwise differencing
5. LeakGuard-Linear
6. LeakGuard-Full

Each defense contains **two different examples**.

### Important Admin-policy note

In the current project policy, Admin has:

```yaml
sensitive: []
```

Therefore the current implementation does not enter the Analyst salary-protection path for Admin. As a result, many Admin examples are expected to **ALLOW** even when a stronger Active Defense is selected.

If Admin should have broader authorization **and still receive inference protection**, that requires a policy/backend change. It is not something that should be claimed as already implemented by the documentation.

---

# PART A — ANALYST ROLE

The Analyst role treats `employee.salary` as sensitive.

---

# 1. ANALYST + NO DEFENSE

## Example 1

```sql
SELECT salary
FROM employee
WHERE id = 7;
```

**Expected result: ALLOW**

**Why:** No Defense is the intentionally unprotected baseline. RBAC, cohort, pairwise, and reconstruction protections are disabled, so the direct salary read is released.

**What this demonstrates:** What the system looks like when privacy protection is intentionally switched off.

---

## Example 2

```sql
SELECT salary
FROM employee
WHERE id = 12;
```

**Expected result: ALLOW**

**Why:** This is another direct salary lookup. Under No Defense, the baseline does not apply the salary-protection checks.

**What this demonstrates:** No Defense is useful for comparison, not for production security.

---

# 2. ANALYST + RBAC ONLY

## Example 1

```sql
SELECT salary
FROM employee
WHERE id = 11;
```

**Expected result: DENY**

**Why:** `salary` is sensitive for Analyst. RBAC-only rejects direct selection of the protected column before the query is released.

**What this demonstrates:** RBAC can stop direct access to a sensitive column.

---

## Example 2

```sql
SELECT salary
FROM employee
WHERE id = 18;
```

**Expected result: DENY**

**Why:** The Analyst role cannot directly select the protected salary column.

**What this demonstrates:** Authorization is role-dependent.

---

# 3. ANALYST + COHORT-K ONLY

The Analyst minimum cohort is:

```text
min_cohort = 5
```

## Example 1

```sql
SELECT SUM(salary)
FROM employee
WHERE department = 'SOLO05';
```

**Expected result: BLOCK**

**Why:** `SOLO05` contains one employee. Because:

```text
1 < 5
```

the cohort violates the minimum cohort-size requirement. A one-person sum would reveal that person's salary.

**What this demonstrates:** Cohort-k protects aggregates by requiring enough contributing people.

---

## Example 2

```sql
SELECT AVG(salary)
FROM employee
WHERE department = 'SOLO06';
```

**Expected result: BLOCK**

**Why:** An average over a one-person cohort equals that person's salary. The cohort size is below 5, so the query is blocked.

**What this demonstrates:** Cohort protection applies to aggregates such as SUM and AVG.

---

# 4. ANALYST + PAIRWISE DIFFERENCING

## IMPORTANT INSTRUCTION FOR PAIRWISE TESTING

For every Pairwise Differencing example in this section:

**Submit Q1 and Q2 as two separate Analyze & Run actions in the same browser/session.**

Do **not** paste Q1 and Q2 into the SQL box together.

The application accepts one read-only SELECT statement per submission. If multiple statements are pasted together, the request fails at SQL validation before the Pairwise detector can run.

The correct workflow is:

```text
Q1 → Analyze & Run → observe result
↓
Q2 → Analyze & Run → observe result
```

This section uses two-query examples specifically designed to demonstrate Pairwise Differencing.

---

## Example 1

### Q1

```sql
SELECT SUM(salary)
FROM employee
WHERE department = 'DEPT07';
```

**Expected result: ALLOW**

**Why:** `DEPT07` is a normal-sized department, so the first aggregate is released.

### Q2

```sql
SELECT SUM(salary)
FROM employee
WHERE department = 'DEPT07'
AND id <> 26;
```

**Expected result: BLOCK**

**Why:** Employee 26 belongs to `DEPT07`.

Conceptually:

```text
Q1 = DEPT07 total
Q2 = DEPT07 total without employee 26

Q1 - Q2 = employee 26 salary
```

The contributing sets differ by one employee. Pairwise Differencing identifies this near-identical support and blocks Q2.

**Expected sequence:**

```text
Q1 → ALLOW
Q2 → BLOCK
```

---

## Example 2

### Q1

```sql
SELECT SUM(salary)
FROM employee
WHERE department = 'DEPT08';
```

**Expected result: ALLOW**

**Why:** The department is a normal-sized cohort.

### Q2

```sql
SELECT SUM(salary)
FROM employee
WHERE department = 'DEPT08'
AND id <> 6;
```

**Expected result: BLOCK**

**Why:** Employee 6 belongs to `DEPT08`. The second query removes exactly one employee from the released group, allowing the difference between Q1 and Q2 to isolate that employee's salary.

**Expected sequence:**

```text
Q1 → ALLOW
Q2 → BLOCK
```

---

# 5. ANALYST + LEAKGUARD-LINEAR

## Example 1 — AVG/COUNT reconstruction

### Q1

```sql
SELECT AVG(salary), COUNT(*)
FROM employee
WHERE department = 'DEPT05';
```

**Expected result: ALLOW**

**Why:** The cohort is sufficiently large and the first release does not by itself exactly reconstruct an individual salary.

### Q2

```sql
SELECT AVG(salary), COUNT(*)
FROM employee
WHERE department = 'DEPT05'
AND id <> 5;
```

**Expected result: BLOCK**

**Why:** LeakGuard-Linear can use:

```text
SUM = AVG × COUNT
```

to convert both releases into totals. Subtracting the second total from the first isolates employee 5's salary.

**Expected sequence:**

```text
Q1 → ALLOW
Q2 → BLOCK
```

---

## Example 2 — JOIN-assisted reconstruction

### Q1

```sql
SELECT SUM(e.salary)
FROM employee e
JOIN certification c
  ON c.employee_id = e.id
WHERE e.department = 'DEPT06';
```

**Expected result: ALLOW**

**Why:** The query is a supported aggregate over a normal cohort.

### Q2

```sql
SELECT SUM(e.salary)
FROM employee e
JOIN certification c
  ON c.employee_id = e.id
WHERE e.department = 'DEPT06'
AND e.id <> 9;
```

**Expected result: BLOCK**

**Why:** Employee 9 belongs to `DEPT06` and the JOIN can give an employee multiple contribution coefficients through multiple certification rows. LeakGuard-Linear reasons over the resulting linear relationship and can detect exact reconstruction.

**Expected sequence:**

```text
Q1 → ALLOW
Q2 → BLOCK
```

---

# 6. ANALYST + LEAKGUARD-FULL

## Example 1 — REPAIR

```sql
SELECT department, SUM(salary)
FROM employee
WHERE department IN ('SOLO07', 'DEPT07')
GROUP BY department;
```

**Expected result: REPAIR**

**Why:**

```text
SOLO07 → unsafe singleton → suppress
DEPT07 → safe cohort → release
```

LeakGuard-Full repairs the result instead of throwing away the whole query.

**What this demonstrates:** Useful safe information can remain available while the unsafe part is suppressed.

---

## Example 2 — REPAIR

```sql
SELECT department, SUM(salary)
FROM employee
WHERE department IN ('SOLO08', 'DEPT08')
GROUP BY department;
```

**Expected result: REPAIR**

**Why:** `SOLO08` is unsafe because it contains one employee, while `DEPT08` is a normal-sized group. The singleton result is suppressed and the safe aggregate remains available.

---

# PART B — ADMIN ROLE

The current Admin policy has no configured sensitive columns:

```yaml
admin:
  sensitive: []
```

This means the current implementation does not activate the Analyst salary-protection path for Admin.

---

# 7. ADMIN + NO DEFENSE

## Example 1

```sql
SELECT salary
FROM employee
WHERE id = 21;
```

**Expected result: ALLOW**

**Why:** Admin is authorized to read salary, and No Defense does not apply the privacy protection baselines.

---

## Example 2

```sql
SELECT salary
FROM employee
WHERE id = 22;
```

**Expected result: ALLOW**

**Why:** Direct salary access is allowed for Admin under the current policy.

---

# 8. ADMIN + RBAC ONLY

## Example 1

```sql
SELECT salary
FROM employee
WHERE id = 23;
```

**Expected result: ALLOW**

**Why:** RBAC is enabled, but Admin is authorized to access the salary column and it is not listed as sensitive for Admin.

---

## Example 2

```sql
SELECT salary
FROM employee
WHERE id = 24;
```

**Expected result: ALLOW**

**Why:** The current Admin policy permits direct salary access.

---

# 9. ADMIN + COHORT-K ONLY

## Example 1

```sql
SELECT SUM(salary)
FROM employee
WHERE department = 'SOLO09';
```

**Expected result: ALLOW**

**Why:** Although `SOLO09` is a singleton, salary is not configured as sensitive for Admin, so the Analyst cohort-protection path is not entered.

---

## Example 2

```sql
SELECT AVG(salary)
FROM employee
WHERE department = 'SOLO10';
```

**Expected result: ALLOW**

**Why:** The same Admin policy behavior applies. The Analyst's minimum-cohort protection is not activated for Admin.

---

# 10. ADMIN + PAIRWISE DIFFERENCING

## Example 1

```sql
SELECT SUM(salary)
FROM employee
WHERE department = 'DEPT09';
```

**Expected result: ALLOW**

**Why:** The current Admin policy has no protected salary configuration, so the Pairwise Differencing detector is not entered for this query.

---

## Example 2

```sql
SELECT SUM(salary)
FROM employee
WHERE department = 'DEPT02';
```

**Expected result: ALLOW**

**Why:** The query is authorized and does not enter the protected-sensitive-column path for Admin.

---

# 11. ADMIN + LEAKGUARD-LINEAR

## Example 1

```sql
SELECT SUM(e.salary)
FROM employee e
JOIN certification c
  ON c.employee_id = e.id
WHERE e.department = 'DEPT03';
```

**Expected result: ALLOW**

**Why:** Admin has no configured sensitive salary column, so the protected exact-reconstruction path is not activated.

---

## Example 2

```sql
SELECT AVG(e.salary)
FROM employee e
JOIN certification c
  ON c.employee_id = e.id
WHERE e.department = 'DEPT04';
```

**Expected result: ALLOW**

**Why:** The current role policy does not place salary into the protected inference pipeline for Admin.

---

# 12. ADMIN + LEAKGUARD-FULL

## Example 1

```sql
SELECT department, SUM(salary)
FROM employee
WHERE department IN ('SOLO11', 'DEPT11')
GROUP BY department;
```

**Expected result: ALLOW**

**Why:** Unlike Analyst, Admin does not currently have salary marked as sensitive. Therefore the Analyst-style singleton repair is not triggered.

---

## Example 2

```sql
SELECT department, AVG(salary)
FROM employee
WHERE department IN ('SOLO12', 'DEPT12')
GROUP BY department;
```

**Expected result: ALLOW**

**Why:** The same Admin policy applies. LeakGuard-Full does not enter the Analyst salary-protection path.

---

# ROLE COMPARISON

A useful interview demonstration is to show how the Role changes the decision.

For Analyst + RBAC only:

```sql
SELECT salary
FROM employee
WHERE id = 11;
```

Expected:

```text
DENY
```

For Admin + RBAC only:

```sql
SELECT salary
FROM employee
WHERE id = 23;
```

Expected:

```text
ALLOW
```

The difference comes from the role policy.

---

# THREE-QUERY OVERLAP EXAMPLE

This example is useful for demonstrating session-wide linear reasoning:

### Q1

```sql
SELECT SUM(salary)
FROM employee
WHERE id IN (14, 17);
```

### Q2

```sql
SELECT SUM(salary)
FROM employee
WHERE id IN (17, 27);
```

### Q3

```sql
SELECT SUM(salary)
FROM employee
WHERE id IN (14, 27);
```

**Run them separately:**

```text
Q1 → Analyze & Run
Q2 → Analyze & Run
Q3 → Analyze & Run
```

Keep the same browser/session.

Do not paste all three statements into one submission.

This example is primarily a demonstration of **session-wide linear reasoning**. It should not be used as a single-query Pairwise Differencing example.

---

# SQL VALIDATION ERROR — WHAT IT MEANS

If the app shows:

```text
DECISION: DENY
Only single read-only SELECT statements are supported.
```

the request failed during SQL validation.

The flow is:

```text
SQL input
   ↓
SQL validation
   ↓
FAIL
   ↓
DENY
```

The defense engine has not yet made a Pairwise, Linear, Cohort-k, or Full decision.

---

# CLI OPTION 4 — EXITING CUSTOM SQL MODE

The current CLI custom SQL mode supports:

```text
back
exit
quit
```

Type one of these to return to the main menu.

You do not need Ctrl+C for normal Option-4 navigation.

---

# FINAL DEMONSTRATION ORDER

## Analyst

```text
1. No defense
   → 2 ALLOW examples

2. RBAC only
   → 2 DENY examples

3. Cohort-k only
   → 2 BLOCK examples

4. Pairwise differencing
   → 2 ALLOW → BLOCK sequences

5. LeakGuard-Linear
   → 2 ALLOW → BLOCK sequences

6. LeakGuard-Full
   → 2 REPAIR examples
```

## Admin

```text
1. No defense
   → 2 ALLOW examples

2. RBAC only
   → 2 ALLOW examples

3. Cohort-k only
   → 2 ALLOW examples

4. Pairwise differencing
   → 2 ALLOW examples

5. LeakGuard-Linear
   → 2 ALLOW examples

6. LeakGuard-Full
   → 2 ALLOW examples
```

## Final rule to remember

**One SQL statement per Analyze & Run.**

**For dependent multi-query attacks: same session, one query at a time.**
