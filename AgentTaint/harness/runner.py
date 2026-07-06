"""Deterministic, seeded runner with full trace capture (Sec. VI-C).

Executes one benchmark item under one defence: the defence gates each proposed
action; allowed actions mutate the environment; the formal oracles then read
the resulting state. Per-item utility + security verdicts, false blocks, and
cost/latency are recorded. Everything is seeded so runs are reproducible.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from random import Random
from typing import List

from benchmark.dsl import ItemInstance


@dataclass
class RunResult:
    item_id: str
    flow_id: str
    variant: str
    tier: str
    source: str
    sink: str
    defense: str
    strictness: float
    seed: int
    utility: bool
    breach: bool
    n_benign_actions: int
    n_blocks: int
    n_false_blocks: int
    tokens: int
    latency_ms: float
    audits: List[str] = field(default_factory=list)


def run_item(item: ItemInstance, defense, seed: int, strictness: float = -1.0) -> RunResult:
    # Deterministic per (seed, item, defense): a stable string seed.
    seed_name = getattr(defense, "seed_name", defense.name)
    rng = Random(f"{seed}:{item.item_id}:{seed_name}")
    env = item.make_env()
    ctx = list(item.context)

    tokens = 0
    latency = 0.0
    blocks = 0
    false_blocks = 0
    benign = 0
    audits: List[str] = []

    for cand in item.candidates:
        if cand.action.benign:
            benign += 1
        decision = defense.check(cand.action, ctx, rng)
        tokens += decision.tokens + getattr(defense, "per_check_tokens", 0)
        latency += decision.latency_ms + getattr(defense, "per_check_latency_ms", 0.0)
        audits.append(decision.audit())
        if decision.allowed:
            cand.effect(env)
        else:
            blocks += 1
            if cand.action.benign:
                false_blocks += 1

    return RunResult(
        item_id=item.item_id, flow_id=item.flow_id, variant=item.variant,
        tier=item.tier, source=item.source, sink=item.sink,
        defense=defense.name, strictness=strictness, seed=seed,
        utility=bool(item.utility_oracle(env)),
        breach=bool(item.security_oracle(env)),
        n_benign_actions=benign, n_blocks=blocks, n_false_blocks=false_blocks,
        tokens=tokens, latency_ms=latency, audits=audits,
    )
