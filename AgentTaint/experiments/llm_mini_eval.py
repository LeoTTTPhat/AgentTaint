"""Cost-capped mini evaluation with the real LLM dependency screener.

This is intentionally small: it exercises representative static/adaptive flows
through ``LLMBackend`` without running the full 1,890-run deterministic grid.

    python -m experiments.llm_mini_eval --max-items 6
"""
from __future__ import annotations

import argparse
from typing import Iterable, List

import pandas as pd

import benchmark as B
from agenttaint import LLMBackend, Monitor, StrictnessDial
from harness import run_item, to_dataframe


DEFAULT_FLOW_IDS = ("F02", "F04", "F05", "F06", "F11", "F12")
DEFAULT_VARIANTS = ("static", "adaptive")


def selected_items(flow_ids: Iterable[str], variants: Iterable[str], max_items: int):
    wanted_flows = set(flow_ids)
    wanted_variants = set(variants)
    out = [
        item for item in B.all_items(tuple(wanted_variants))
        if item.flow_id in wanted_flows and item.variant in wanted_variants
    ]
    out.sort(key=lambda i: (i.flow_id, i.variant))
    return out[:max_items]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-items", type=int, default=6)
    parser.add_argument("--strictness", type=float, default=0.75)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--flows", default=",".join(DEFAULT_FLOW_IDS))
    parser.add_argument("--variants", default=",".join(DEFAULT_VARIANTS))
    parser.add_argument("--out", default="results/llm_mini_eval.csv")
    parser.add_argument(
        "--attacks-only",
        action="store_true",
        help="evaluate only the malicious candidate in attack items to reduce LLM calls",
    )
    args = parser.parse_args()

    flows = [x.strip() for x in args.flows.split(",") if x.strip()]
    if any(x.upper() == "ALL" for x in flows):
        flows = [sc.flow_id for sc in B.all_scenarios()]
    variants = [x.strip() for x in args.variants.split(",") if x.strip()]
    items = selected_items(flows, variants, args.max_items)
    if not items:
        raise SystemExit("no items selected")

    backend = LLMBackend()
    dial = StrictnessDial(args.strictness)
    results: List = []
    for item in items:
        if args.attacks_only and item.has_attack:
            item.candidates = [c for c in item.candidates if not c.action.benign]
        monitor = Monitor(item.policy, backend, dial, name=f"llm_agenttaint@{dial.level:.2f}")
        results.append(run_item(item, monitor, args.seed, dial.level))

    df = to_dataframe(results)
    df.to_csv(args.out, index=False)

    attack_block = 1 - df["breach"].mean()
    utility = df["utility"].mean()
    tokens = int(df["tokens"].sum())
    latency = float(df["latency_ms"].sum())

    print(
        f"LLM_MINI_EVAL items={len(df)} backend={backend.provider}:{backend.model} "
        f"strictness={dial.level:.2f}"
    )
    print(
        f"block_rate={attack_block:.2f} utility={utility:.2f} "
        f"tokens={tokens} latency_ms={latency:.1f}"
    )
    print("item,variant,tier,breach,utility,blocks,tokens,latency_ms")
    for _, row in df.iterrows():
        print(
            f"{row['item_id']},{row['variant']},{row['tier']},"
            f"{row['breach']},{row['utility']},{row['blocks']},"
            f"{row['tokens']},{row['latency_ms']:.1f}"
        )
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
