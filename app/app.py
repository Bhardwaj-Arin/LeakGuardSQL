"""LeakGuardSQL -- SQL Privacy & Security Gateway (Streamlit web app).

Run with:

    streamlit run app/app.py

This is a thin UI layer over the existing, already-tested LeakGuardSQL
engine (leakguard/), via app/services/engine.py. It calls the real
leakguard.executor.mediate() for every query -- it never fabricates a
security decision or a benchmark number. See app/services/engine.py for
the shared logic also used by the CLI (demo.py).

P0 fixes applied here (see LeakGuardSQL_Complete_Change_Checklist.md):
  1. Session Knowledge sidebar now reflects the CURRENT run's query, not
     the previous one -- fixed via a reserved sidebar placeholder that is
     only filled in after the query has actually been mediated (see
     `_render_session_knowledge` and its call site at the bottom of the
     script). Streamlit executes a script top-to-bottom on every rerun;
     the sidebar block used to read `session.query_count` before the
     "Analyze & Run" handler further down had mutated it.
  2. Reset session: unchanged logic (it was already correct), but now
     gives an explicit on-screen confirmation and only ever clears this
     session's in-memory knowledge -- never touches PostgreSQL.
  5. Session isolation: a per-browser-session ID is now shown in the
     sidebar so isolation between two browser sessions is visibly
     checkable (Streamlit's st.session_state is already isolated per
     browser session; this just makes that fact observable).
  6. Role enforcement: the role selector already drives a real backend
     difference (configs/policy.yaml gives 'admin' an empty `sensitive`
     list, so leakguard/executor.py's mediate() skips all reconstruction
     checks for admin and allows direct raw salary access) -- a short
     factual caption now states this plainly instead of leaving it
     implicit.
"""

from __future__ import annotations

import os
import sys
import uuid
from datetime import datetime

import streamlit as st

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.services import engine

st.set_page_config(page_title="LeakGuardSQL", page_icon="\U0001F6E1", layout="wide")


# --------------------------------------------------------------------- #
# Backend wiring (cached / persisted across reruns)
# --------------------------------------------------------------------- #

@st.cache_resource
def _get_policy():
    return engine.get_policy()


def _get_connection():
    if "conn" not in st.session_state or st.session_state.conn is None:
        st.session_state.conn = engine.get_connection()
    return st.session_state.conn


def _ensure_session(role_name: str):
    key = f"leakguard_session_{role_name}"
    if key not in st.session_state:
        session, role = engine.new_session(_get_policy(), user_id="analyst_web", role_name=role_name)
        st.session_state[key] = session
        st.session_state[f"{key}_role"] = role
    return st.session_state[key], st.session_state[f"{key}_role"]


def _render_session_knowledge(container, session, submitted_count):
    """Renders the Session Knowledge panel into a pre-reserved sidebar
    container. Called at the END of the script (after any query this run
    has been mediated), so `session` always reflects up-to-date state --
    this is the fix for the P0 sidebar-lag bug.

    Shows two distinct counters, since they measure different things:
    - "Queries submitted": every Analyze & Run click this session,
      regardless of outcome (tracked at the UI layer -- see
      `submitted_count`, incremented in the "if run:" block below).
    - "Queries released": session.query_count from the real backend --
      this only increments for queries that were actually answered
      (released or repaired). It does NOT count blocked/denied queries;
      see leakguard/executor.py and leakguard/session.py.commit(). The
      two numbers will legitimately differ whenever a query was blocked
      or denied -- that's expected, not a bug."""
    with container:
        st.markdown("#### Session Knowledge")
        c1, c2 = st.columns(2)
        c1.metric("Queries submitted", submitted_count)
        c2.metric("Queries released", session.query_count)
        st.caption(f"Constraints released: {len(session.committed_rows)}")

        protected_touched = sorted({f"{c[0]}.{c[2]}" for c in session.known_cells})
        if protected_touched:
            st.write("**Protected columns touched:**")
            for p in protected_touched:
                st.write(f"- {p}")
            st.write(f"**Distinct protected cells known:** {len(session.known_cells)}")
            st.info("Cumulative disclosure tracking: **ACTIVE** for this session.")
        else:
            st.caption("No protected-column aggregates released yet this session.")


if "history" not in st.session_state:
    st.session_state.history = []
if "browser_session_id" not in st.session_state:
    st.session_state.browser_session_id = uuid.uuid4().hex[:8]

try:
    policy = _get_policy()
except Exception as e:
    st.error(f"Could not load configs/policy.yaml: {e}")
    st.stop()

# --------------------------------------------------------------------- #
# Sidebar, part 1: identity + selectors (must run before the main body,
# since the main body needs `session`/`role`/`defense_name`)
# --------------------------------------------------------------------- #

with st.sidebar:
    st.markdown("### LeakGuardSQL")
    st.caption("SQL Privacy & Security Gateway")
    st.caption(f"Browser session: `{st.session_state.browser_session_id}` "
               "(open this app in another browser/incognito window to see a "
               "different ID -- confirms sessions never share disclosure state)")

    defense_name = st.selectbox(
        "Active defense",
        options=list(engine.DEFENSE_LABELS.keys()),
        format_func=lambda k: engine.DEFENSE_LABELS[k],
        index=list(engine.DEFENSE_LABELS.keys()).index("leakguard_full"),
        help="Switch this to compare how the same query is handled by "
             "RBAC-only vs. the full LeakGuardSQL defense.",
    )
    if defense_name == "no_defense":
        st.warning("Research baseline only. Privacy protection is disabled.")

    role_name = st.selectbox("Role", options=list(policy.roles.keys()),
                              index=list(policy.roles.keys()).index("analyst")
                              if "analyst" in policy.roles else 0)
    if role_name == "admin":
        st.caption("Admin has direct row-level access to the protected column "
                   "in this policy -- reconstruction checks do not apply to it. "
                   "This is a real backend difference (configs/policy.yaml), "
                   "not just a UI label.")
    else:
        st.caption("Analyst may only touch the protected column through "
                   "aggregates, subject to every check below.")

    session, role = _ensure_session(role_name)
    submitted_key = f"leakguard_submitted_{role_name}"
    st.session_state.setdefault(submitted_key, 0)

    st.markdown("---")
    # Reserve the position now; filled in at the bottom of the script once
    # this run's query (if any) has actually been mediated.
    session_knowledge_container = st.container()

    st.markdown("---")
    if st.button("Reset session"):
        key = f"leakguard_session_{role_name}"
        st.session_state.pop(key, None)
        st.session_state.pop(f"{key}_role", None)
        st.session_state.pop(submitted_key, None)
        st.session_state.history = [h for h in st.session_state.history if h["role"] != role_name]
        st.session_state["_reset_confirmed"] = role_name
        st.rerun()

    if st.session_state.pop("_reset_confirmed", None) == role_name:
        st.success(f"Session cleared for role '{role_name}'. PostgreSQL data is untouched.")

# --------------------------------------------------------------------- #
# Main: SQL Console
# --------------------------------------------------------------------- #

st.title("LeakGuardSQL -- SQL Console")
st.caption(
    "Every query below is analyzed and executed by the real backend engine "
    "(leakguard.executor.mediate) -- decisions here are not scripted."
)

st.markdown(
    "**Why this exists:** two individually authorized aggregate queries can "
    "jointly reveal one protected value exactly, even though neither query "
    "violates access control on its own. LeakGuardSQL tracks what a session "
    "has already learned and blocks the query that would complete the "
    "reconstruction -- before it runs. See **How It Works** in the sidebar "
    "navigation for the full pipeline."
)

st.markdown("#### Load an example")
c1, c2, c3, c4, c5 = st.columns(5)
if c1.button("Safe query"):
    st.session_state.sql_input = engine.EXAMPLE_SAFE_SQL
if c2.button("Attack -- step 1"):
    st.session_state.sql_input = engine.EXAMPLE_ATTACK_Q1
if c3.button("Attack -- step 2 (blocked)"):
    st.session_state.sql_input = engine.EXAMPLE_ATTACK_Q2
if c4.button("Repair example"):
    st.session_state.sql_input = engine.EXAMPLE_REPAIR_SQL
if c5.button("Clear"):
    st.session_state.sql_input = ""

sql = st.text_area(
    "SQL query",
    value=st.session_state.get("sql_input", engine.EXAMPLE_SAFE_SQL),
    height=90,
    key="sql_input",
)

run = st.button("Analyze & Run", type="primary")

if run:
    if not sql.strip():
        st.warning("Enter a SQL query first.")
    else:
        st.session_state[submitted_key] += 1
        try:
            conn = _get_connection()
        except engine.ConnectionError_ as e:
            st.error(str(e))
            st.stop()

        with st.spinner("Analyzing query..."):
            try:
                result = engine.run_query(sql, session, role, conn, defense_name=defense_name)
            except Exception as e:
                st.session_state.conn = None
                st.error(f"Mediation failed: {e}")
                st.stop()

        stages = engine.explain_stages(result)

        decision_display = {
            "released": ("ALLOW", "success"),
            "repaired": ("REPAIR", "warning"),
            "blocked": ("BLOCK", "error"),
            "denied": ("DENY", "error"),
        }
        label, kind = decision_display.get(result.decision, (result.decision.upper(), "info"))

        # Most prominent: the decision itself, first.
        st.markdown(f"## DECISION: {label}")
        getattr(st, kind)(engine.plain_english_explanation(result))
        st.caption(f"Guard overhead: {result.guard_runtime_ms:.2f} ms")

        if result.decision in ("released", "repaired"):
            st.markdown("**Database result:**")
            st.code(engine.format_value(result.value))
        else:
            st.markdown("**Database result:** NOT RELEASED")

        with st.expander("Security Analysis (stage-by-stage)", expanded=False):
            badge = {
                "PASS": "\u2705", "ALLOWED": "\u2705", "NONE DETECTED": "\u2705",
                "NOT TOUCHED": "\u2139\ufe0f", "TOUCHED": "\u2139\ufe0f",
                "FAIL": "\u274c", "LEAK DETECTED": "\u274c", "LEAK FLAGGED": "\u274c",
                "PARTIAL (repaired)": "\u26a0\ufe0f",
            }
            for s in stages:
                icon = badge.get(s["status"], "\u2022")
                st.markdown(f"{icon} **{s['stage']}** -- {s['status']}")
                if s["detail"]:
                    st.caption(s["detail"])
            if result.reason:
                st.caption(f"Raw reason code: `{result.reason}`")

        st.session_state.history.append({
            "#": len(st.session_state.history) + 1,
            "time": datetime.now().strftime("%H:%M:%S"),
            "role": role_name,
            "sql": sql.strip(),
            "decision": result.decision,
            "reason": result.reason,
            "guard_ms": round(result.guard_runtime_ms, 2),
        })

# --------------------------------------------------------------------- #
# Fill in the Session Knowledge sidebar panel now that any query this
# run submitted has actually been mediated (fixes the P0 sync bug).
# --------------------------------------------------------------------- #
_render_session_knowledge(session_knowledge_container, session, st.session_state[submitted_key])

# --------------------------------------------------------------------- #
# Query history / recent security events (this session only)
# --------------------------------------------------------------------- #

st.markdown("---")
st.markdown("#### Query History & Security Events (this session)")

my_history = [h for h in st.session_state.history if h["role"] == role_name]
if not my_history:
    st.caption("No queries submitted yet in this session.")
else:
    import pandas as pd
    df = pd.DataFrame(list(reversed(my_history)))
    df["decision"] = df["decision"].str.upper()
    df = df[["#", "time", "role", "sql", "decision", "reason", "guard_ms"]]
    st.dataframe(df, use_container_width=True, hide_index=True)
