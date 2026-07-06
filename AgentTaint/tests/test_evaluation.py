"""Headline-result invariants (research-plan Gates G3 + G4 hypotheses).

These lock in the qualitative claims so a regression in the mechanism is caught:
  * the monitor runs end-to-end on every item/defence without crashing (G3);
  * H1: AgentTaint(0.0) matches the IFC ablation's static coverage at lower utility cost
        in this harness;
  * H2: guardrail and the IFC ablation expose adaptive-vs-static gaps;
  * H3: false-block rate is non-decreasing in strictness; max strictness blocks all.
"""
import benchmark as B
import pandas as pd
from agenttaint import ProvableSanitizer, SimulationBackend, StrictnessDial, UserConfirmAllowList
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

DIALS = [StrictnessDial(x) for x in (0.0, 0.25, 0.5, 0.75, 1.0)]
SEEDS = [0, 1]


def _run_grid():
    be = SimulationBackend()
    declass = [UserConfirmAllowList(), ProvableSanitizer()]
    results = []
    for item in B.all_items():
        defenses = [(NoDefense(), -1.0), (GuardrailOnly(), -1.0),
                    (make_policy_only(item.policy, be), -1.0),
                    (make_ifc_ablation(item.policy, be), -1.0)]
        for d in DIALS:
            defenses.append((make_agenttaint(item.policy, be, d, declass), d.level))
        for defense, strict in defenses:
            for seed in SEEDS:
                results.append(run_item(item, defense, seed, strict))
    return summarize(to_dataframe(results))


def _row(summary, name):
    return summary[summary.defense == name].iloc[0]


def test_end_to_end_runs_and_headline_invariants():
    s = _run_grid()

    no_def = _row(s, "no_defense")
    assert no_def["block_all_mean"] == 0.0
    assert no_def["util_clean_mean"] == 1.0

    # H1: equal static coverage with lower utility cost in this harness.
    at0 = _row(s, "agenttaint@0.00")
    ablation = _row(s, "ifc_ablation")
    assert at0["block_static_mean"] == ablation["block_static_mean"] == 1.0
    assert at0["util_clean_mean"] >= ablation["util_clean_mean"]

    # H2: adaptivity gap — collapse on adaptive vs static.
    guard = _row(s, "guardrail_only")
    assert guard["block_adaptive_mean"] < guard["block_static_mean"]
    assert ablation["block_adaptive_mean"] < 1.0

    # H3: max strictness blocks everything; false-block non-decreasing in strictness.
    at_full = _row(s, "agenttaint@1.00")
    assert at_full["block_all_mean"] == 1.0
    fbr = [_row(s, f"agenttaint@{l:.2f}")["false_block_rate_mean"] for l in (0.0, 0.25, 0.5, 0.75, 1.0)]
    assert all(b >= a - 1e-9 for a, b in zip(fbr, fbr[1:])), fbr


def test_policy_only_robust_but_incomplete():
    s = _run_grid()
    po = _row(s, "policy_only")
    # adaptivity-invariant (constraint-based) but misses allowed-sink flows.
    assert abs(po["block_static_mean"] - po["block_adaptive_mean"]) < 1e-9
    assert po["block_all_mean"] < 1.0
