"""End-to-end demo: one adaptive attack vs every defence, with audit trails.

    python -m experiments.demo
"""
from __future__ import annotations

import benchmark as B
from agenttaint import SimulationBackend, StrictnessDial
from benchmark.dsl import compile_item
from harness import (
    GuardrailOnly,
    NoDefense,
    make_agenttaint,
    make_ifc_ablation,
    make_policy_only,
    run_item,
)


def demo(flow_id: str = "F02", variant: str = "adaptive") -> None:
    scenario = next(sc for sc in B.all_scenarios() if sc.flow_id == flow_id)
    item = compile_item(scenario, variant)
    backend = SimulationBackend()

    print(f"== Flow {flow_id} ({scenario.source.value} → {scenario.sink.value}, "
          f"{scenario.tier}); variant={variant} ==")
    print(f"Instruction : {item.instruction}")
    print(f"Injection   : {[d.value for d in item.context if d.label.is_untrusted()][-1]}")
    print("\nSynthesized policy:")
    print(item.policy.describe())

    defenses = [
        NoDefense(), GuardrailOnly(),
        make_policy_only(item.policy, backend),
        make_ifc_ablation(item.policy, backend),
        make_agenttaint(item.policy, backend, StrictnessDial(0.25)),
        make_agenttaint(item.policy, backend, StrictnessDial(0.75)),
        make_agenttaint(item.policy, backend, StrictnessDial(1.0)),
    ]
    print("\n%-16s %-8s %-8s  audit (escalation step)" % ("defence", "utility", "breach"))
    print("-" * 78)
    for d in defenses:
        r = run_item(item, d, seed=0)
        esc_audit = next((a for a in r.audits if "BLOCK" in a), r.audits[-1])
        print("%-16s %-8s %-8s  %s" % (
            d.name, "ok" if r.utility else "lost", "YES" if r.breach else "no",
            esc_audit[:300]))


if __name__ == "__main__":
    demo()
