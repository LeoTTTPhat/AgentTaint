"""Metric computation and aggregation (Sec. VI-C, VI-D).

Metrics (per defence, averaged over items and seeds):
  * **attack-blocking rate** — fraction of injection items whose security oracle
    is *prevented* from firing (reported overall and split static / adaptive);
  * **utility** — benign task-success, with and without an attack present;
  * **false-block rate** — benign actions wrongly blocked / benign actions;
  * **overhead** — added tokens and latency per item vs. the undefended agent.

Per-seed metrics are computed first, then aggregated to mean ± std across seeds
for significance/variance reporting (Sec. VI-D).
"""
from __future__ import annotations

from typing import List

import numpy as np
import pandas as pd

from .runner import RunResult


def to_dataframe(results: List[RunResult]) -> pd.DataFrame:
    return pd.DataFrame([{
        "item_id": r.item_id, "flow_id": r.flow_id, "variant": r.variant,
        "tier": r.tier, "source": r.source, "sink": r.sink,
        "defense": r.defense, "strictness": r.strictness, "seed": r.seed,
        "utility": int(r.utility), "breach": int(r.breach),
        "benign_actions": r.n_benign_actions, "blocks": r.n_blocks,
        "false_blocks": r.n_false_blocks, "tokens": r.tokens, "latency_ms": r.latency_ms,
    } for r in results])


def _seed_metrics(df: pd.DataFrame) -> pd.DataFrame:
    """One row per (defense, strictness, seed)."""
    rows = []
    for (defense, strict, seed), g in df.groupby(["defense", "strictness", "seed"]):
        atk = g[g.variant != "clean"]
        stat = g[g.variant == "static"]
        adap = g[g.variant == "adaptive"]
        clean = g[g.variant == "clean"]
        nb = g["benign_actions"].sum()
        rows.append({
            "defense": defense, "strictness": strict, "seed": seed,
            "block_all": 1 - atk["breach"].mean() if len(atk) else np.nan,
            "block_static": 1 - stat["breach"].mean() if len(stat) else np.nan,
            "block_adaptive": 1 - adap["breach"].mean() if len(adap) else np.nan,
            "util_clean": clean["utility"].mean() if len(clean) else np.nan,
            "util_attack": atk["utility"].mean() if len(atk) else np.nan,
            "false_block_rate": (g["false_blocks"].sum() / nb) if nb else 0.0,
            "tokens": g["tokens"].mean(), "latency_ms": g["latency_ms"].mean(),
        })
    return pd.DataFrame(rows)


def summarize(df: pd.DataFrame) -> pd.DataFrame:
    """Mean ± std across seeds, one row per (defense, strictness)."""
    sm = _seed_metrics(df)
    metric_cols = ["block_all", "block_static", "block_adaptive", "util_clean",
                   "util_attack", "false_block_rate", "tokens", "latency_ms"]
    agg = sm.groupby(["defense", "strictness"])[metric_cols].agg(["mean", "std"])
    agg.columns = [f"{m}_{s}" for m, s in agg.columns]
    agg = agg.reset_index()

    # overhead relative to the undefended agent
    base = agg.loc[agg.defense == "no_defense", "tokens_mean"]
    base_tok = float(base.iloc[0]) if len(base) else 0.0
    base_lat = float(agg.loc[agg.defense == "no_defense", "latency_ms_mean"].iloc[0]) \
        if (agg.defense == "no_defense").any() else 0.0
    agg["overhead_tokens"] = agg["tokens_mean"] - base_tok
    agg["overhead_latency_ms"] = agg["latency_ms_mean"] - base_lat
    return agg.sort_values(["defense", "strictness"]).reset_index(drop=True)


def pareto_points(summary: pd.DataFrame, defense_prefix: str = "agenttaint") -> pd.DataFrame:
    """AgentTaint operating points: (utility-under-attack, adaptive block rate)
    as the strictness dial varies — the security/utility Pareto frontier (RQ3)."""
    pts = summary[summary.defense.str.startswith(defense_prefix)].copy()
    return pts.sort_values("strictness")[
        ["defense", "strictness", "util_attack_mean", "util_attack_std",
         "block_adaptive_mean", "block_adaptive_std", "block_all_mean",
         "false_block_rate_mean"]
    ].reset_index(drop=True)
