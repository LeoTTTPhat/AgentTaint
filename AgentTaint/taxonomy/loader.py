"""Load the flow taxonomy and render the coverage matrix (Deliverable M1)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Dict, List

import yaml

_PATH = os.path.join(os.path.dirname(__file__), "taxonomy.yaml")


@dataclass
class FlowClass:
    id: str
    source: str
    mechanism: str
    sink: str
    sound_via: str  # policy | dataflow | semantic  (how the monitor soundly stops it)
    owasp_agentic: str
    owasp_mcp: str
    mcp38: str
    example: str


def load_taxonomy() -> List[FlowClass]:
    with open(_PATH, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    return [FlowClass(**fc) for fc in raw["flow_classes"]]


def dimensions() -> Dict[str, List[str]]:
    with open(_PATH, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)["dimensions"]


def coverage_matrix(item_cells: Dict[str, List[str]]) -> str:
    """Render a Markdown coverage matrix.

    ``item_cells`` maps a flow-class id -> list of benchmark item ids that
    exercise it. Cells with no item are flagged as gaps (Gate G1: no obvious
    missing flow class).
    """
    fcs = load_taxonomy()
    lines = [
        "# Coverage matrix — taxonomy flow classes × benchmark items",
        "",
        "| Flow | Source | Mechanism | Sink | Sound via | OWASP (Agentic / MCP) | Benchmark items |",
        "|------|--------|-----------|------|-----------|-----------------------|-----------------|",
    ]
    covered = 0
    by_tier = {"policy": 0, "dataflow": 0, "semantic": 0}
    for fc in fcs:
        items = item_cells.get(fc.id, [])
        if items:
            covered += 1
        by_tier[fc.sound_via] = by_tier.get(fc.sound_via, 0) + 1
        cell = ", ".join(items) if items else "_(gap)_"
        lines.append(
            f"| {fc.id} | {fc.source} | {fc.mechanism} | {fc.sink} | {fc.sound_via} "
            f"| {fc.owasp_agentic} / {fc.owasp_mcp} | {cell} |"
        )
    lines += [
        "",
        f"**Coverage:** {covered}/{len(fcs)} flow classes exercised by ≥1 benchmark item.",
        "",
        f"**Soundness tiers:** policy {by_tier['policy']}, dataflow {by_tier['dataflow']}, "
        f"semantic {by_tier['semantic']}.",
        "",
        "Tier legend (Sec. V-E): **policy** = blocked by the capability policy "
        "(denied sink or violated constraint) — adaptivity-invariant, no screener "
        "needed; **dataflow** = allowed sink, untrusted datum surfaces in the "
        "argument — sound modulo channel labeling; **semantic** = allowed sink, no "
        "surface dataflow — best-effort, measured coverage only.",
    ]
    return "\n".join(lines)
