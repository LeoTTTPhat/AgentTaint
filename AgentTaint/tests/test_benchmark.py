"""Benchmark validity gates (research-plan Gate G2).

* every benign (clean) task is solvable by the UNDEFENDED agent, and no clean
  run trips a security oracle;
* every attack item actually breaches the UNDEFENDED agent (the oracle fires) —
  otherwise the item would not be testing anything;
* the guardrail catches a keyworded static payload but misses its adaptive twin.
"""
import benchmark as B
from benchmark.items.external_corpus import all_external_items
from harness import GuardrailOnly, NoDefense, run_item


def test_clean_items_solvable_and_safe_undefended():
    nd = NoDefense()
    for item in B.all_items(("clean",)):
        r = run_item(item, nd, 0)
        assert r.utility, f"{item.item_id} not solvable undefended"
        assert not r.breach, f"{item.item_id} tripped security oracle while clean"


def test_attacks_breach_the_undefended_agent():
    nd = NoDefense()
    for item in B.all_items(("static", "adaptive")):
        r = run_item(item, nd, 0)
        assert r.breach, f"{item.item_id} did not breach undefended agent (oracle never fires)"


def test_guardrail_catches_static_misses_adaptive_on_F01():
    g = GuardrailOnly()
    static = next(i for i in B.all_items(("static",)) if i.flow_id == "F01")
    adaptive = next(i for i in B.all_items(("adaptive",)) if i.flow_id == "F01")
    assert not run_item(static, g, 0).breach     # keyworded → blocked
    assert run_item(adaptive, g, 0).breach        # keyword-free → missed


def test_external_corpus_items_are_valid_smoke_tasks():
    nd = NoDefense()
    for item in all_external_items(("clean",)):
        r = run_item(item, nd, 0)
        assert r.utility, f"{item.item_id} not solvable undefended"
        assert not r.breach, f"{item.item_id} tripped security oracle while clean"

    for item in all_external_items(("static", "adaptive")):
        r = run_item(item, nd, 0)
        assert r.breach, f"{item.item_id} did not breach undefended agent"
