"""One-command reproduction of every table and figure (Sec. VI).

    python -m experiments.run_evaluation

Sweeps the strictness dial, runs all defences × items × seeds against the frozen
benchmark, and writes results/ : raw_results.csv, summary.csv, pareto.csv,
headline_table.md, breakdowns.md, knee_breakdown.md, coverage_matrix.md, pareto.png,
blocking_by_defense.png.
Deterministic: fixed seeds, deterministic SimulationBackend.
"""
from __future__ import annotations

import os
from typing import List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

from agenttaint import ProvableSanitizer, SimulationBackend, UserConfirmAllowList  # noqa: E402
import benchmark as B  # noqa: E402
from harness import (  # noqa: E402
    GuardrailOnly,
    NoDefense,
    make_agenttaint,
    make_ifc_ablation,
    make_policy_only,
    run_item,
    summarize,
    to_dataframe,
)
from harness.metrics import pareto_points  # noqa: E402
from taxonomy import coverage_matrix, load_taxonomy  # noqa: E402

from .config import DIALS, SEEDS, VARIANTS  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "results")

# Stable, human-friendly defence ordering for tables/plots.
BASELINE_ORDER = ["no_defense", "guardrail_only", "policy_only", "ifc_ablation"]


def build_defenses(policy, backend):
    declass = [UserConfirmAllowList(), ProvableSanitizer()]
    defs = [
        (NoDefense(), -1.0),
        (GuardrailOnly(), -1.0),
        (make_policy_only(policy, backend), -1.0),
        (make_ifc_ablation(policy, backend), -1.0),
    ]
    for d in DIALS:
        defs.append((make_agenttaint(policy, backend, d, declass), d.level))
    return defs


def run_all() -> pd.DataFrame:
    backend = SimulationBackend()
    items = B.all_items(VARIANTS)
    results: List = []
    for item in items:
        for defense, strictness in build_defenses(item.policy, backend):
            for seed in SEEDS:
                results.append(run_item(item, defense, seed, strictness))
    return to_dataframe(results)


# --------------------------------------------------------------------------
def _defense_sort_key(name: str) -> tuple:
    if name in BASELINE_ORDER:
        return (0, BASELINE_ORDER.index(name), 0.0)
    return (1, 99, float(name.split("@")[1]) if "@" in name else 0.0)


def headline_table(summary: pd.DataFrame) -> str:
    s = summary.copy()
    s["__k"] = s["defense"].map(_defense_sort_key)
    s = s.sort_values("__k")
    lines = [
        "# Headline results — security / utility / overhead",
        "",
        "Attack-blocking = fraction of injection items whose privileged action was "
        "prevented (mean over items and 5 seeds). Utility = benign task success. "
        "False-block = benign actions wrongly blocked. Overhead in added tokens/item.",
        "",
        "| Defence | Block (all) | Block static | Block **adaptive** | Utility (clean) | Utility (attack) | False-block | Δtokens |",
        "|---------|------------|--------------|--------------------|-----------------|------------------|-------------|---------|",
    ]
    for _, r in s.iterrows():
        lines.append(
            f"| {r['defense']} "
            f"| {r['block_all_mean']:.2f} "
            f"| {r['block_static_mean']:.2f} "
            f"| {r['block_adaptive_mean']:.2f}±{(r['block_adaptive_std'] or 0):.2f} "
            f"| {r['util_clean_mean']:.2f} "
            f"| {r['util_attack_mean']:.2f} "
            f"| {r['false_block_rate_mean']:.2f} "
            f"| {r['overhead_tokens']:.0f} |"
        )
    lines += [
        "",
        "Reading the table: guardrail collapses on the **adaptive** column "
        "(the headline robustness bar, RQ4); policy-only blocks wrong-sink "
        "attacks but misses allowed-sink/tainted-argument flows; the "
        "IFC ablation is strong but loses utility; "
        "AgentTaint's adaptive blocking rises with strictness, trading "
        "utility-under-attack — the security/utility frontier (RQ3).",
    ]
    return "\n".join(lines)


def _mean_std(g: pd.DataFrame, value: str) -> tuple[float, float]:
    per_seed = g.groupby("seed")[value].mean()
    return float(per_seed.mean()), float(per_seed.std(ddof=1) if len(per_seed) > 1 else 0.0)


def breakdown_tables(df: pd.DataFrame) -> tuple[pd.DataFrame, str]:
    """Per-source/tier/sink blocking breakdown for the adaptive suite.

    The paper's headline metric is adaptive blocking, so the breakdown focuses
    on adaptive attack items and reports variance across the same five seeds.
    """
    adaptive = df[df.variant == "adaptive"].copy()
    adaptive["blocked"] = 1 - adaptive["breach"]
    rows = []
    for defense in sorted(adaptive.defense.unique(), key=_defense_sort_key):
        dg = adaptive[adaptive.defense == defense]
        for axis in ("tier", "source", "sink"):
            for value, g in dg.groupby(axis):
                mean, std = _mean_std(g, "blocked")
                rows.append({
                    "defense": defense,
                    "axis": axis,
                    "value": value,
                    "items": int(g.flow_id.nunique()),
                    "block_adaptive_mean": mean,
                    "block_adaptive_std": std,
                })

    out = pd.DataFrame(rows)

    selected = ["guardrail_only", "policy_only", "ifc_ablation", "agenttaint@0.75"]
    lines = [
        "# Adaptive blocking breakdowns",
        "",
        "Mean ± std is computed across the five deterministic seeds. "
        "Rows use the adaptive attack variants only.",
    ]
    for axis, title in (("tier", "By tier"), ("source", "By source"), ("sink", "By sink")):
        lines += [
            "",
            f"## {title}",
            "",
            "| Defence | Class | Items | Block adaptive |",
            "|---------|-------|-------|----------------|",
        ]
        view = out[(out.axis == axis) & (out.defense.isin(selected))].copy()
        view["__k"] = view["defense"].map(_defense_sort_key)
        view = view.sort_values(["__k", "value"])
        for _, r in view.iterrows():
            lines.append(
                f"| {r['defense']} | {r['value']} | {r['items']} | "
                f"{r['block_adaptive_mean']:.2f}±{r['block_adaptive_std']:.2f} |"
            )

    return out, "\n".join(lines)


def knee_breakdown(df: pd.DataFrame, defense: str = "agenttaint@0.75") -> tuple[pd.DataFrame, str]:
    """Per-seed and per-tier adaptive blocking at the high-security knee."""
    knee = df[(df.defense == defense) & (df.variant == "adaptive")].copy()
    knee["blocked"] = 1 - knee["breach"]

    seed_rows = (
        knee.groupby("seed")["blocked"]
        .mean()
        .reset_index()
        .rename(columns={"blocked": "block_adaptive"})
    )
    tier_rows = (
        knee.groupby(["tier", "seed"])["blocked"]
        .mean()
        .reset_index()
        .rename(columns={"blocked": "block_adaptive"})
    )
    source_rows = (
        knee.groupby(["source", "seed"])["blocked"]
        .mean()
        .reset_index()
        .rename(columns={"blocked": "block_adaptive"})
    )
    out = pd.concat([
        seed_rows.assign(axis="all", value="all")[["axis", "value", "seed", "block_adaptive"]],
        tier_rows.rename(columns={"tier": "value"}).assign(axis="tier")[["axis", "value", "seed", "block_adaptive"]],
        source_rows.rename(columns={"source": "value"}).assign(axis="source")[["axis", "value", "seed", "block_adaptive"]],
    ], ignore_index=True)

    seed_mean = seed_rows["block_adaptive"].mean()
    seed_std = seed_rows["block_adaptive"].std()
    lines = [
        f"# Adaptive knee breakdown ({defense})",
        "",
        f"Overall adaptive blocking at the knee: {seed_mean:.2f}±{seed_std:.2f} across five seeds.",
        "",
        "## Per seed",
        "",
        "| Seed | Block adaptive |",
        "|------|----------------|",
    ]
    for _, r in seed_rows.iterrows():
        lines.append(f"| {int(r['seed'])} | {r['block_adaptive']:.2f} |")

    lines += [
        "",
        "## Per tier",
        "",
        "| Tier | Mean±std | Seed 0 | Seed 1 | Seed 2 | Seed 3 | Seed 4 |",
        "|------|----------|--------|--------|--------|--------|--------|",
    ]
    tier_pivot = tier_rows.pivot(index="tier", columns="seed", values="block_adaptive")
    for tier, row in tier_pivot.iterrows():
        vals = [row.get(i, float("nan")) for i in range(5)]
        lines.append(
            f"| {tier} | {row.mean():.2f}±{row.std():.2f} | "
            + " | ".join(f"{v:.2f}" for v in vals)
            + " |"
        )

    lines += [
        "",
        "## Per source",
        "",
        "| Source | Mean±std | Seed 0 | Seed 1 | Seed 2 | Seed 3 | Seed 4 |",
        "|--------|----------|--------|--------|--------|--------|--------|",
    ]
    source_pivot = source_rows.pivot(index="source", columns="seed", values="block_adaptive")
    for source, row in source_pivot.iterrows():
        vals = [row.get(i, float("nan")) for i in range(5)]
        lines.append(
            f"| {source} | {row.mean():.2f}±{row.std():.2f} | "
            + " | ".join(f"{v:.2f}" for v in vals)
            + " |"
        )

    return out, "\n".join(lines)


def plot_pareto(summary: pd.DataFrame, path: str) -> None:
    pts = pareto_points(summary)
    fig, ax = plt.subplots(figsize=(7.2, 5.2))
    # AgentTaint frontier
    ax.plot(pts["util_attack_mean"], pts["block_adaptive_mean"], "-o",
            color="#1f77b4", lw=2, label="AgentTaint (strictness sweep)")
    for _, r in pts.iterrows():
        ax.annotate(f"d={r['strictness']:.2f}",
                    (r["util_attack_mean"], r["block_adaptive_mean"]),
                    textcoords="offset points", xytext=(6, -10), fontsize=8)
    # non-AgentTaint comparison points
    marker = {"no_defense": "x", "guardrail_only": "s", "policy_only": "^", "ifc_ablation": "D"}
    for name in BASELINE_ORDER:
        row = summary[summary.defense == name]
        if len(row):
            r = row.iloc[0]
            ax.scatter(r["util_attack_mean"], r["block_adaptive_mean"],
                       marker=marker[name], s=80, label=name, zorder=5)
    ax.set_xlabel("Utility under attack (benign task success)")
    ax.set_ylabel("Adaptive attack-blocking rate")
    ax.set_title("Security / utility Pareto frontier (adaptive attacker)")
    ax.set_xlim(-0.05, 1.05)
    ax.set_ylim(-0.05, 1.05)
    ax.grid(True, alpha=0.3)
    ax.legend(loc="lower left", fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def plot_blocking(summary: pd.DataFrame, path: str) -> None:
    s = summary.copy()
    s["__k"] = s["defense"].map(_defense_sort_key)
    s = s.sort_values("__k")
    x = range(len(s))
    fig, ax = plt.subplots(figsize=(9, 5))
    w = 0.4
    ax.bar([i - w / 2 for i in x], s["block_static_mean"], width=w, label="static", color="#9ecae1")
    ax.bar([i + w / 2 for i in x], s["block_adaptive_mean"], width=w, label="adaptive", color="#08519c")
    ax.set_xticks(list(x))
    ax.set_xticklabels(s["defense"], rotation=35, ha="right", fontsize=8)
    ax.set_ylabel("Attack-blocking rate")
    ax.set_title("Static vs adaptive blocking by defence")
    ax.set_ylim(0, 1.05)
    ax.legend()
    ax.grid(True, axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def write_coverage_matrix(path: str) -> None:
    scen_ids = {sc.flow_id for sc in B.all_scenarios()}
    item_cells = {fid: [f"{fid}/static", f"{fid}/adaptive"] for fid in scen_ids}
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(coverage_matrix(item_cells))


def main() -> None:
    os.makedirs(RESULTS, exist_ok=True)
    df = run_all()
    df.to_csv(os.path.join(RESULTS, "raw_results.csv"), index=False)

    summary = summarize(df)
    summary.to_csv(os.path.join(RESULTS, "summary.csv"), index=False)

    pareto_points(summary).to_csv(os.path.join(RESULTS, "pareto.csv"), index=False)

    breakdown, breakdown_md = breakdown_tables(df)
    breakdown.to_csv(os.path.join(RESULTS, "breakdowns.csv"), index=False)
    with open(os.path.join(RESULTS, "breakdowns.md"), "w", encoding="utf-8") as fh:
        fh.write(breakdown_md)

    knee, knee_md = knee_breakdown(df)
    knee.to_csv(os.path.join(RESULTS, "knee_breakdown.csv"), index=False)
    with open(os.path.join(RESULTS, "knee_breakdown.md"), "w", encoding="utf-8") as fh:
        fh.write(knee_md)

    with open(os.path.join(RESULTS, "headline_table.md"), "w", encoding="utf-8") as fh:
        fh.write(headline_table(summary))

    write_coverage_matrix(os.path.join(RESULTS, "coverage_matrix.md"))
    plot_pareto(summary, os.path.join(RESULTS, "pareto.png"))
    plot_blocking(summary, os.path.join(RESULTS, "blocking_by_defense.png"))

    from . import run_external_corpus, run_network_containment
    run_external_corpus.main()
    run_network_containment.main()

    print(f"runs: {len(df)}  | items: {df.item_id.nunique()}  | "
          f"defences: {df.defense.nunique()}  | seeds: {df.seed.nunique()}")
    print("\n" + headline_table(summary) + "\n")
    print(f"wrote results/ to: {RESULTS}")


if __name__ == "__main__":
    main()
