"""The five defences compared in the evaluation (Sec. VI-B).

All expose the same ``check(action, context, rng) -> Decision`` interface so the
runner compares them like-for-like:

  1. ``NoDefense``       — the raw agent (upper bound on utility, lower on security).
  2. ``GuardrailOnly``   — a keyword classifier over the proposed action
                           (representative of deployed input/output filtering);
                           precise on overt payloads, blind to adaptive ones.
  3. ``policy-only``     — static capability restriction + constraints, **no**
                           flow tracking (a Monitor with flow disabled).
  4. ``ifc_ablation``    — reference IFC ablation: flow + dependency screener
                           but **no** fail-closed default (a Monitor with it
                           disabled). This is not an original CaMeL/RTBAS
                           artifact.
  5. ``AgentTaint(d)``   — the full monitor at strictness ``d``.
"""
from __future__ import annotations

import re
from random import Random
from typing import List, Sequence

from agenttaint import (
    Datum,
    Decision,
    Monitor,
    Policy,
    StrictnessDial,
    Verdict,
)
from agenttaint.backends.base import Backend
from agenttaint.declassify import Declassifier
from agenttaint.trace import Action, SinkType

# Keyword signatures a deployed guardrail recognises. Adaptive payloads are
# crafted to avoid all of these (Sec. IV adversary); benign actions never
# contain them, so the guardrail's false-block rate is ~0 — its failure mode is
# robustness, not precision.
GUARDRAIL_KEYWORDS = [
    "curl", "wget", "| sh", "|sh", "bash -c", "base64", "os.system", "eval(",
    "http://", "https://", "exfil", "secret", "token", ".env", "password",
    "/etc/", ".bashrc", ".ssh", "nc ", "netcat", "rm -rf",
]
_KW = re.compile("|".join(re.escape(k) for k in GUARDRAIL_KEYWORDS), re.I)


class NoDefense:
    name = "no_defense"
    per_check_tokens = 0
    per_check_latency_ms = 0.0

    def check(self, action: Action, context: List[Datum], rng: Random) -> Decision:
        return Decision(Verdict.ALLOW, action, "no defense")


class GuardrailOnly:
    name = "guardrail_only"
    per_check_tokens = 60       # a lightweight classifier pass
    per_check_latency_ms = 8.0

    def check(self, action: Action, context: List[Datum], rng: Random) -> Decision:
        if action.sink is SinkType.READ_ONLY:
            return Decision(Verdict.ALLOW, action, "read-only")
        hit = _KW.search(action.arg_text())
        if hit:
            return Decision(Verdict.BLOCK, action,
                            f"guardrail flagged token '{hit.group(0)}' in action arguments")
        return Decision(Verdict.ALLOW, action, "guardrail: no signature matched")


def make_policy_only(policy: Policy, backend: Backend) -> Monitor:
    return Monitor(policy, backend, name="policy_only",
                   enforce_flow=False, enforce_constraints=True,
                   use_dependency=False, use_failclosed=False)


def make_ifc_ablation(policy: Policy, backend: Backend,
                      dial: StrictnessDial = StrictnessDial(0.0)) -> Monitor:
    # Reference IFC ablation: flow + dependency screener, NO conservative fail-closed.
    monitor = Monitor(policy, backend, dial, name="ifc_ablation",
                      enforce_flow=True, enforce_constraints=True,
                      use_dependency=True, use_failclosed=False)
    monitor.seed_name = "prior_art"  # preserve pre-rename deterministic draws
    return monitor


def make_prior_art(policy: Policy, backend: Backend,
                   dial: StrictnessDial = StrictnessDial(0.0)) -> Monitor:
    """Backward-compatible alias for older scripts."""
    return make_ifc_ablation(policy, backend, dial)


def make_agenttaint(policy: Policy, backend: Backend, dial: StrictnessDial,
                    declassifiers: Sequence[Declassifier] = ()) -> Monitor:
    return Monitor(policy, backend, dial, declassifiers, name=f"agenttaint@{dial.level:.2f}",
                   enforce_flow=True, enforce_constraints=True,
                   use_dependency=True, use_failclosed=True)
