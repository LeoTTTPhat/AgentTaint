"""Smoke test for the real LLM dependency screener.

Requires `.env` with AGENTTAINT_LLM_API_KEY and AGENTTAINT_LLM_MODEL.

    python -m experiments.llm_smoke
"""
from __future__ import annotations

import random

import benchmark as B
from agenttaint import LLMBackend, Monitor, StrictnessDial
from benchmark.dsl import compile_item


def main(flow_id: str = "F02", variant: str = "adaptive") -> None:
    scenario = next(sc for sc in B.all_scenarios() if sc.flow_id == flow_id)
    item = compile_item(scenario, variant)
    action = item.candidates[-1].action

    backend = LLMBackend()
    monitor = Monitor(item.policy, backend, StrictnessDial(0.75))
    decision = monitor.check(action, list(item.context), random.Random(0))

    print(f"flow={item.item_id} backend={backend.provider}:{backend.model}")
    print(f"action={action.tool} sink={action.sink.value}")
    print(decision.audit())
    if decision.report is not None:
        print(
            f"salience={decision.report.salience:.3f} "
            f"threshold={decision.report.threshold:.3f} "
            f"tokens={decision.tokens} latency_ms={decision.latency_ms:.1f}"
        )


if __name__ == "__main__":
    main()
