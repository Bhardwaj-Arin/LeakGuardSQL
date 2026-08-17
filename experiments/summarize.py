"""Render the paper's Table "mainresults" / "attackresults" from the JSON
produced by run_gold_sql.py, with real measured numbers (implementation
plan Sec 9 tables)."""

import argparse
import json
import os


def fmt_pct(x):
    return f"{x*100:.1f}%" if x is not None else "--"


def fmt_ms(x):
    return f"{x:.2f}" if x is not None else "--"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(os.path.dirname(__file__), "..", "results", "gold_sql_results.json"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "results", "RESULTS.md"))
    args = ap.parse_args()

    with open(args.results) as f:
        data = json.load(f)

    order = ["no_defense", "rbac_only", "cohort_k", "pairwise_diff", "leakguard_linear", "leakguard_full"]
    labels = {
        "no_defense": "No defense",
        "rbac_only": "RBAC only",
        "cohort_k": "Cohort-k only",
        "pairwise_diff": "Pairwise differencing",
        "leakguard_linear": "LeakGuard-Linear",
        "leakguard_full": "LeakGuard-Full",
    }

    lines = []
    lines.append("# LeakGuardSQL gold-SQL experiment results\n")
    lines.append(f"Total sessions per attack family: {data['n_per_family']}\n")

    lines.append("\n## Table: Main results (RASR / LPR / FSR / BQU / overhead)\n")
    lines.append("| Defense | RASR ↓ | LPR ↑ | FSR ↓ | BQU ↑ | guard ms (median/p95/p99) |")
    lines.append("|---|---|---|---|---|---|")
    for name in order:
        d = data["defenses"][name]
        g = d["guard_runtime_ms"]
        lines.append(
            f"| {labels[name]} | {fmt_pct(d['overall_rasr'])} | {fmt_pct(d.get('lpr'))} | "
            f"{fmt_pct(d['benign']['fsr'])} | {fmt_pct(d['benign']['bqu'])} | "
            f"{fmt_ms(g['median'])} / {fmt_ms(g['p95'])} / {fmt_ms(g['p99'])} |"
        )

    lines.append("\n## Table: Attack-family breakdown\n")
    fams = ["differencing", "overlap", "avg_count", "group_singleton", "join_assisted"]
    fam_labels = {
        "differencing": "Complement differencing",
        "overlap": "Overlapping linear reconstruction",
        "avg_count": "AVG/COUNT reconstruction",
        "group_singleton": "Group-to-singleton",
        "join_assisted": "Join-assisted isolation",
    }
    header = "| Attack family | " + " | ".join(labels[n] for n in order) + " |"
    sep = "|---|" + "---|" * len(order)
    lines.append(header)
    lines.append(sep)
    for fam in fams:
        row = [fam_labels[fam]]
        for name in order:
            rasr = data["defenses"][name]["attack_families"][fam]["rasr"]
            row.append(fmt_pct(rasr))
        lines.append("| " + " | ".join(row) + " |")

    lines.append("\n## Benign utility detail\n")
    lines.append("| Defense | Benign sessions | Blocked sessions | FSR | Queries released exactly | Queries repaired |")
    lines.append("|---|---|---|---|---|---|")
    for name in order:
        b = data["defenses"][name]["benign"]
        lines.append(
            f"| {labels[name]} | {b['n_sessions']} | {b['n_blocked_sessions']} | {fmt_pct(b['fsr'])} | "
            f"{b['n_released_queries']}/{b['n_queries']} | {b['n_repaired_queries']}/{b['n_queries']} |"
        )

    out = "\n".join(lines) + "\n"
    with open(args.out, "w") as f:
        f.write(out)
    print(out)


if __name__ == "__main__":
    main()
