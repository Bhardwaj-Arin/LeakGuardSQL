"""How It Works -- static explanation page. Reuses docs/architecture.svg
(the same diagram in the project README) so there is exactly one diagram
to keep in sync, not two."""

from __future__ import annotations

import os
import sys

import streamlit as st

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DIAGRAM_PATH = os.path.join(REPO_ROOT, "docs", "architecture.svg")

st.set_page_config(page_title="LeakGuardSQL -- How It Works", page_icon="\U0001F4D8", layout="wide")

st.title("How LeakGuardSQL Works")

st.markdown(
    "LeakGuardSQL is **not** a machine-learning prediction model. It is a "
    "session-aware SQL mediation firewall: a layer that sits between an "
    "analyst and PostgreSQL and makes an allow / block / repair decision "
    "on every query, based on what the *session* has already learned -- "
    "not just whether this one query is individually authorized."
)

st.markdown("### The core idea")
st.markdown(
    "Traditional access control (RBAC) asks: *\"Is this user allowed to "
    "run this query?\"* -- checked per query, with no memory.\n\n"
    "LeakGuardSQL asks a stronger question: *\"Even if this query is "
    "individually authorized, could it -- combined with everything this "
    "session already knows -- let someone solve for a protected value "
    "exactly?\"*"
)

st.markdown("### Pipeline")
if os.path.exists(DIAGRAM_PATH):
    import base64
    with open(DIAGRAM_PATH, "rb") as f:
        svg_b64 = base64.b64encode(f.read()).decode("ascii")
    st.markdown(
        f'<img src="data:image/svg+xml;base64,{svg_b64}" style="width:100%;max-width:820px;" />',
        unsafe_allow_html=True,
    )
else:
    st.warning("docs/architecture.svg not found.")

st.markdown("### Stage by stage")

stages = [
    ("1. Parse & canonicalize", "parser.py",
     "SQLGlot resolves aliases, inlines CTEs/subqueries, and rejects any "
     "SQL outside the supported linear fragment (no MIN/MAX, window "
     "functions, or set operations). Two differently-written queries that "
     "mean the same thing collapse to one canonical form, so disguising a "
     "query doesn't change the decision."),
    ("2. Authorization (RBAC)", "policy.py / executor.py",
     "The classic check: is this table/column allowed for this role at "
     "all? Necessary, but -- as the benchmark shows -- not sufficient on "
     "its own."),
    ("3. Support extraction", "support.py",
     "A hidden, trusted query finds exactly which protected subjects "
     "contributed to this aggregate, and with what multiplicity (a JOIN "
     "can count someone more than once). It never returns the sensitive "
     "values themselves."),
    ("4. Constraint encoding", "constraints.py",
     "Every SUM/AVG over the protected column becomes one linear equation "
     "over the protected cells it touched."),
    ("5. Reconstruction analysis", "detector.py",
     "The session's accumulated equations, plus this candidate query's "
     "equation, are reduced to Reduced Row-Echelon Form using exact "
     "rational arithmetic (SymPy -- never floating point). If any "
     "protected value becomes isolated (solvable), the query is blocked "
     "and the specific cell is named."),
    ("6. Repair or block", "repair.py",
     "If only part of a GROUP BY result is unsafe, that part alone is "
     "suppressed and the safe groups are still released. If nothing safe "
     "survives, the query is blocked entirely."),
    ("7. Execute (if permitted)", "executor.py",
     "Only now does the real SQL run against PostgreSQL -- analysis "
     "happens strictly before execution, never after."),
    ("8. Commit session state", "session.py",
     "Only genuinely released information is added to what the session "
     "\"knows\". Blocked or repaired-away results are never counted."),
]

for name, module, desc in stages:
    with st.expander(f"{name}  ({module})"):
        st.write(desc)

st.markdown("### The two-query attack this defends against")
st.code(
    "Q1: SELECT SUM(salary) FROM employee;                 -> released\n"
    "Q2: SELECT SUM(salary) FROM employee WHERE id <> 1;    -> BLOCKED\n\n"
    "Both queries are individually authorized. But Q1 - Q2 would give\n"
    "employee 1's exact salary -- so Q2 is blocked before it ever runs.",
    language="text",
)
st.caption(
    "Try this yourself on the SQL Console page using the 'Attack -- step 1' "
    "and 'Attack -- step 2' example buttons."
)

st.markdown("### What this is (and isn't)")
st.markdown(
    "- **Is:** a research-oriented prototype demonstrating exact, "
    "provable defense against multi-query linear reconstruction attacks.\n"
    "- **Is not:** a production-hardened enterprise security product -- "
    "session state is in-memory, and this pass covers gold SQL only "
    "(no natural-language layer).\n"
    "- Full scope, limitations, and measured results: see `FINDINGS.md` "
    "and `results/RESULTS.md` in the repository."
)
