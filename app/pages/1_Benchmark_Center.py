"""Benchmark Center -- reads the real, already-generated benchmark output
(results/gold_sql_results.json, produced by experiments/run_gold_sql.py)
and displays it. This page never hard-codes or invents numbers; if the
results file is missing it says so and gives the exact commands to
generate it, rather than showing placeholder data.
"""

from __future__ import annotations

import os
import sys

import streamlit as st

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from app.services import engine

st.set_page_config(page_title="LeakGuardSQL -- Benchmark Center", page_icon="\U0001F4CA", layout="wide")

st.title("Benchmark Center")
st.caption(
    "Results from InferSQLBench -- the project's own synthetic attack-session "
    "benchmark, run against a live, seeded PostgreSQL database. See README.md "
    "and results/RESULTS.md for the full methodology."
)

data = engine.load_benchmark_results()

if data is None:
    st.warning("No benchmark results found yet.")
    st.markdown(
        "Generate them from the repository root:\n\n"
        "```bash\n"
        "python3 benchmark/generate_sessions.py\n"
        "python3 experiments/run_gold_sql.py\n"
        "python3 experiments/summarize.py\n"
        "```\n\n"
        "Then reload this page."
    )
    st.stop()

import pandas as pd

n_per_family = data.get("n_per_family", {})
st.caption(
    "Sessions per attack family: "
    + ", ".join(f"{fam}: {n}" for fam, n in n_per_family.items())
)

st.markdown("#### Main results")
rows = []
for name, label in engine.DEFENSE_LABELS.items():
    d = data["defenses"].get(name)
    if not d:
        continue
    g = d["guard_runtime_ms"]
    rows.append({
        "Defense": label,
        "Attack success rate": f"{d['overall_rasr'] * 100:.1f}%",
        "Leakage prevention rate": f"{d['lpr'] * 100:.1f}%",
        "False suppression rate": f"{d['benign']['fsr'] * 100:.1f}%",
        "Benign query utility": f"{d['benign']['bqu'] * 100:.1f}%",
        "Guard ms (median / p95 / p99)": f"{g['median']:.2f} / {g['p95']:.2f} / {g['p99']:.2f}",
    })
st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

st.markdown("#### Attack-family breakdown (attack success rate)")
fam_names = sorted({fam for d in data["defenses"].values() for fam in d["attack_families"]})
fam_rows = []
for fam in fam_names:
    row = {"Attack family": fam}
    for name, label in engine.DEFENSE_LABELS.items():
        d = data["defenses"].get(name)
        if not d or fam not in d["attack_families"]:
            continue
        row[label] = f"{d['attack_families'][fam]['rasr'] * 100:.0f}%"
    fam_rows.append(row)
st.dataframe(pd.DataFrame(fam_rows), use_container_width=True, hide_index=True)

st.markdown("#### Benign-session utility detail")
benign_rows = []
for name, label in engine.DEFENSE_LABELS.items():
    d = data["defenses"].get(name)
    if not d:
        continue
    b = d["benign"]
    benign_rows.append({
        "Defense": label,
        "Benign sessions": b["n_sessions"],
        "Blocked sessions": b["n_blocked_sessions"],
        "Queries released": f"{b['n_released_queries']}/{b['n_queries']}",
        "Queries repaired": b["n_repaired_queries"],
    })
st.dataframe(pd.DataFrame(benign_rows), use_container_width=True, hide_index=True)

st.markdown("---")
st.caption(
    "These numbers are read directly from results/gold_sql_results.json. "
    "Re-run the commands above after any code change to regenerate them -- "
    "this page will always reflect whatever that file currently contains."
)
