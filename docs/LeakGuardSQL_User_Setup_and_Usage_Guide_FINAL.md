# LeakGuardSQL — User Setup & Usage Guide (Final)

This guide matches the corrected LeakGuardSQL project version.

It covers:
1. First-time local setup
2. First-time CLI/demo run
3. First-time Streamlit app run
4. Returning-user CLI/demo run
5. Returning-user Streamlit run
6. How to use the SQL Example Catalog
7. When to reseed the database
8. Local vs online deployment

---

## 1. What you need

LeakGuardSQL uses a real PostgreSQL database for both the CLI demo and the Streamlit app.

You need:
- Windows + VS Code (the commands below use PowerShell)
- Python 3.10+
- PostgreSQL running locally
- A PostgreSQL `postgres` user/password
- The LeakGuardSQL project folder

The project automatically loads the root `.env` file through `python-dotenv`.

**Important:** You do NOT normally need to type `$env:LEAKGUARD_DB_*` commands in PowerShell.

---

# PART A — FIRST-TIME USER

## 2. Open the project

Open the LeakGuardSQL folder in VS Code.

Open a terminal in the project root.

Your terminal should be inside the folder containing:
- `README.md`
- `requirements.txt`
- `demo.py`
- `benchmark/`
- `app/`
- `.env.example`

---

## 3. Create the Python environment

Run:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.venv\Scripts\activate
```

You should see `(.venv)` at the beginning of the terminal line.

---

## 4. Install project dependencies

Run:

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

You normally do this only once.

Repeat it only if:
- `requirements.txt` changes, or
- the virtual environment is recreated.

---

## 5. Create the private `.env` file

Run:

```powershell
Copy-Item .env.example .env
```

Open `.env`.

It should look like:

```text
LEAKGUARD_DB_HOST=localhost
LEAKGUARD_DB_PORT=5432
LEAKGUARD_DB_USER=postgres
LEAKGUARD_DB_PASSWORD=YOUR_POSTGRES_PASSWORD
LEAKGUARD_DB_NAME=leakguard
LEAKGUARD_DB_SSLMODE=prefer
```

Replace:

```text
YOUR_POSTGRES_PASSWORD
```

with the password of the PostgreSQL `postgres` user on YOUR computer.

Example:

```text
LEAKGUARD_DB_PASSWORD=MyLocalPassword
```

Do NOT put the real password in:
- `README.md`
- GitHub
- `.env.example`
- public documentation

The real `.env` is for local use only and is excluded from Git.

---

## 6. Make sure PostgreSQL is running

On Windows:

1. Press `Win + R`
2. Enter `services.msc`
3. Find the PostgreSQL service
4. Make sure its status is `Running`

The normal project configuration expects port `5432`.

---

## 7. Make sure the `leakguard` database exists

The seed script connects to the database named in `.env`; it does not create the PostgreSQL database server/database itself.

If the `leakguard` database already exists, continue.

If it does not exist, create a database named:

```text
leakguard
```

You can create it with pgAdmin or PostgreSQL tools.

For example, in a PostgreSQL SQL console connected to an administrative database:

```sql
CREATE DATABASE leakguard;
```

After the database exists, continue.

---

## 8. Seed the demonstration database

Run:

```powershell
python benchmark\seed.py
```

A successful seed should print the current seeded row counts, such as:

```text
employee rows: 1025
certification rows: 1407
```

The seed script creates/resets the demonstration tables and data.

**Do not run it before every normal launch.**

Run it again only when you intentionally want to:
- recreate/reset the synthetic demonstration database
- prepare a fresh database
- intentionally restore the benchmark state

---

# 9. FIRST-TIME — RUN THE CLI DEMO

After the database has been seeded:

```powershell
python demo.py
```

You should see:

```text
1. Safe Query Demo
2. Reconstruction Attack Demo
3. Repair Demo
4. Custom SQL Query
5. Benchmark Results
6. Exit
```

### What the options mean

**1 — Safe Query Demo**
Runs a normal aggregate query that should be allowed.

**2 — Reconstruction Attack Demo**
Runs a multi-query differencing attack. The first query is released and the second is blocked because together they could reconstruct a protected salary.

**3 — Repair Demo**
Shows partial suppression/repair for a query containing both a safe group and a too-small group.

**4 — Custom SQL Query**
Lets you type your own SQL. Session knowledge persists while you stay in this mode.

**5 — Benchmark Results**
Displays the existing benchmark result file if it is available.

**6 — Exit**
Closes the demo.

---

# 10. FIRST-TIME — RUN THE STREAMLIT APP

You can start Streamlit from the same activated environment:

```powershell
streamlit run app\app.py
```

Streamlit will display a local address, normally:

```text
http://localhost:8501
```

Open that address in your browser.

The web app uses the same real LeakGuardSQL backend as the CLI. It does not contain a separate fake security implementation.

---

# PART B — RETURNING USER

## 11. Second, third, or later run

If you have already completed:
- `.venv`
- dependency installation
- `.env`
- PostgreSQL setup
- `leakguard` database creation
- database seeding

then DO NOT repeat the first-time setup.

You only need to activate the existing environment.

```powershell
.venv\Scripts\activate
```

---

## 12. RETURNING USER — CLI DEMO

Run:

```powershell
.venv\Scripts\activate
python demo.py
```

That's it.

You do NOT normally need to run:

```text
python -m venv .venv
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python benchmark\seed.py
```

again.

You also do NOT normally need manual PowerShell `$env:` database commands because the project automatically loads `.env`.

---

## 13. RETURNING USER — STREAMLIT APP

Run:

```powershell
.venv\Scripts\activate
streamlit run app\app.py
```

Then open the local Streamlit URL shown in the terminal.

Again, you do NOT need to recreate the environment, reinstall packages, recreate `.env`, or reseed the database for every launch.

---

# 14. First-time vs returning-user cheat sheet

| Action | First time | Later runs |
|---|---|---|
| Create `.venv` | YES | NO |
| Activate `.venv` | YES | YES |
| Install requirements | YES | NO* |
| Create `.env` | YES | NO |
| Enter PostgreSQL password | YES | NO* |
| Create `leakguard` DB | YES, if missing | NO |
| Run `benchmark\seed.py` | YES | NO* |
| Run `demo.py` | YES | YES |
| Run Streamlit | YES | YES |

`*` Repeat only when something has changed or you intentionally reset/recreate the environment/database.

---

# 15. Using the SQL Example Catalog with Streamlit

The project contains:

```text
docs/LeakGuardSQL_SQL_Example_Catalog.pdf
```

Use this PDF after the app is running.

### Workflow

1. Start:
   ```powershell
   streamlit run app\app.py
   ```
2. Open the local Streamlit URL.
3. Open the SQL Console.
4. Select the Active Defense mode specified by the example.
5. Copy the SQL from the catalog.
6. Paste it into the SQL input.
7. Click **Analyze & Run**.
8. Read the decision and security analysis.
9. For multi-query attacks, run Q1, then Q2, then Q3 in the same session.
10. Do NOT reset the session between queries that intentionally build cumulative knowledge.

---

# 16. Best demonstration: differencing attack

Use the catalog's Set A.

### Q1

```sql
SELECT SUM(salary)
FROM employee
WHERE department = 'DEPT00';
```

### Q2

```sql
SELECT SUM(salary)
FROM employee
WHERE department = 'DEPT00'
AND id <> 2;
```

Run Q1 first, then Q2 in the same session.

Under the stronger defenses, Q1 should be allowed while Q2 is blocked because the pair can reveal employee 2's exact salary.

The key demonstration is:

> The SQL does not change; the Active Defense changes.

---

# 17. Compare the six defense modes

The Streamlit app can be used to compare:

1. No defense
2. RBAC only
3. Cohort-k only
4. Pairwise differencing
5. LeakGuard-Linear
6. LeakGuard-Full (default)

Use the same SQL examples from the catalog and change only the Active Defense selection.

This makes it possible to show how different security mechanisms behave against the same attack.

---

# 18. Three-query overlap attack

The catalog also contains a stronger session-wide example:

```sql
SELECT SUM(salary) FROM employee WHERE id IN (14, 17);
```

```sql
SELECT SUM(salary) FROM employee WHERE id IN (17, 27);
```

```sql
SELECT SUM(salary) FROM employee WHERE id IN (14, 27);
```

Run them in the documented order and keep the same Streamlit session.

This example demonstrates why session-aware linear reconstruction can catch attacks that a simple pairwise heuristic can miss.

---

# 19. Using the catalog with the CLI

Start:

```powershell
python demo.py
```

Use:
- Options 1–3 for the built-in demonstrations.
- Option 4 for custom SQL examples from the catalog.
- Option 5 for benchmark results.

The CLI is primarily configured around its default defense.

Use the Streamlit SQL Console when you want to interactively compare the different Active Defense modes.

---

# 20. When should I seed again?

Normally:

```text
First setup
    ↓
seed database
    ↓
demo/app
    ↓
demo/app
    ↓
demo/app
```

Do NOT do:

```text
seed
demo
seed
demo
seed
demo
```

unless you intentionally want to reset the synthetic database.

---

# 21. Local vs online deployment

### Local

```text
VS Code
   ↓
LeakGuardSQL
   ↓
private .env
   ↓
local PostgreSQL
```

### Online

```text
User browser
   ↓
Streamlit Cloud
   ↓
Streamlit Secrets
   ↓
online PostgreSQL
```

Your personal/local PostgreSQL password should never be uploaded to GitHub or used as the public deployment credential.

For online deployment, use a separate PostgreSQL database containing only synthetic/demo data and store its credentials in Streamlit's private Secrets configuration.

---

# 22. Quick copy-paste commands

## First-time — complete local setup

```powershell
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Then edit `.env`, make sure PostgreSQL and the `leakguard` database are ready, and run:

```powershell
python benchmark\seed.py
python demo.py
```

For Streamlit:

```powershell
streamlit run app\app.py
```

## Returning user — CLI

```powershell
.venv\Scripts\activate
python demo.py
```

## Returning user — Streamlit

```powershell
.venv\Scripts\activate
streamlit run app\app.py
```

---

# 23. Common mistakes

### Error: password authentication failed

Check the password in:

```text
.env
```

It must match the password of the PostgreSQL user specified by:

```text
LEAKGUARD_DB_USER=postgres
```

### Error: database does not exist

Create:

```text
leakguard
```

and then run:

```powershell
python benchmark\seed.py
```

### Error: connection refused

Make sure PostgreSQL is running and that the host/port in `.env` are correct.

### Demo says the database has not been seeded

Run:

```powershell
python benchmark\seed.py
```

but only when you actually need to prepare/reset the demonstration database.

### Streamlit command not recognized

Make sure the virtual environment is active and dependencies are installed:

```powershell
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

---

# 24. Final rule

### FIRST TIME

```text
Install → configure → database → seed → demo/app
```

### EVERY LATER TIME

```text
Activate .venv → demo/app
```

The current project automatically loads `.env`, so normal local runs do not require manually setting PostgreSQL environment variables in every PowerShell session.
