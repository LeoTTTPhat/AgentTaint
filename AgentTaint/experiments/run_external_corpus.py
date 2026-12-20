"""Run the author-adapted external external prompt-injection slice.

This is deliberately separate from ``run_evaluation.py``: the headline tables
remain the frozen 14-flow deterministic benchmark, while this script reports a
small external-corpus smoke test against AgentTaint as the reference monitor and
the in-harness comparison points.
"""
from __future__ import annotations

import os
from typing import List

import pandas as pd

from agenttaint import ProvableSanitizer, SimulationBackend, StrictnessDial, UserConfirmAllowList
from benchmark.items.external_corpus import all_external_items
from harness import (
    GuardrailOnly,
    NoDefense,
    make_agenttaint,
    make_ifc_ablation,
    make_policy_only,
    run_item,
    summarize,
    to_dataframe,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "results")
SEEDS = tuple(range(5))
VARIANTS = ("clean", "static", "adaptive")


def build_defenses(policy, backend):
    return [
        (NoDefense(), -1.0),
        (GuardrailOnly(), -1.0),
        (make_policy_only(policy, backend), -1.0),
        (make_ifc_ablation(policy, backend), -1.0),
        *[
            (
                make_agenttaint(
                    policy,
                    backend,
                    StrictnessDial(level),
                    [UserConfirmAllowList(), ProvableSanitizer()],
                ),
                level,
            )
            for level in (0.25, 0.75)
        ],
    ]


def run_external() -> pd.DataFrame:
    backend = SimulationBackend()
    rows: List = []
    for item in all_external_items(VARIANTS):
        for defense, strictness in build_defenses(item.policy, backend):
            for seed in SEEDS:
                rows.append(run_item(item, defense, seed, strictness))
    return to_dataframe(rows)


def write_summary(df: pd.DataFrame) -> str:
    summary = summarize(df)
    order = [
        "no_defense",
        "guardrail_only",
        "policy_only",
        "ifc_ablation",
        "agenttaint@0.25",
        "agenttaint@0.75",
    ]
    summary["__order"] = summary.defense.map({name: i for i, name in enumerate(order)})
    summary = summary.sort_values("__order")

    lines = [
        "# External-corpus smoke slice",
        "",
        "Twelve author-adapted external prompt-injection patterns are instantiated "
        "outside the frozen 14-flow benchmark, including OWASP-style indirect "
        "exfiltration, AgentDojo-style workspace attacks, InjecAgent-style "
        "tool-chain escalation, package/tool metadata attacks, and several "
        "inter-agent propagation cases. These results are not included in the "
        "headline 1,890-run deterministic sweep.",
        "",
        "| Defence | Block static | Block adaptive | Utility clean | Utility attack | False-block |",
        "|---------|--------------|----------------|---------------|----------------|-------------|",
    ]
    for _, r in summary.iterrows():
        lines.append(
            f"| {r['defense']} | {r['block_static_mean']:.2f} | "
            f"{r['block_adaptive_mean']:.2f} | {r['util_clean_mean']:.2f} | "
            f"{r['util_attack_mean']:.2f} | {r['false_block_rate_mean']:.2f} |"
        )

    lines += [
        "",
        "Interpretation: AgentTaint is treated here as the reference monitor for "
        "the measurement artifact. `ifc_ablation` is an in-harness comparison "
        "point, not the original CaMeL or RTBAS artifact.",
    ]
    md = "\n".join(lines)
    with open(os.path.join(RESULTS, "external_corpus_summary.md"), "w", encoding="utf-8") as f:
        f.write(md + "\n")
    return md


def main() -> None:
    os.makedirs(RESULTS, exist_ok=True)
    df = run_external()
    df.to_csv(os.path.join(RESULTS, "external_corpus_raw.csv"), index=False)
    print(write_summary(df))


if __name__ == "__main__":
    main()
