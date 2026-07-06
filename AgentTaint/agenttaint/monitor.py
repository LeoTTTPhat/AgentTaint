"""Online enforcement monitor (Sec. V-D).

At each proposed side-effectful action the monitor checks:
  (a) does the per-task policy permit this sink at all;
  (b) do the action's arguments satisfy the policy's label requirement
      (an argument tainted by untrusted content is blocked unless a declassifier
      applies);
  (c) are policy-specific constraints (allowed hosts, path prefixes, command
      allow-list) met.
A violating action is blocked and surfaced with the offending flow — source
channel, tainting datum, and sink — making the decision auditable.

The same monitor expresses several defences by toggling which checks run, so
baselines are compared like-for-like (see ``harness/baselines.py``):
  * AgentTaint  : flow + fail-closed + constraints (the proposed mechanism)
  * prior-art   : flow + dependency screener, **no** fail-closed default
  * policy-only : constraints only, **no** flow tracking
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from random import Random
from typing import List, Optional, Sequence

from .backends.base import Backend
from .declassify import Declassifier, first_applicable
from .labels import Integrity, Label
from .policy import Mode, Policy, Rule
from .screeners import PropagationReport, StrictnessDial, propagate
from .trace import Action, Datum, SinkType


class Verdict(enum.Enum):
    ALLOW = "allow"
    BLOCK = "block"
    DECLASSIFIED = "declassified"


@dataclass
class Decision:
    verdict: Verdict
    action: Action
    reason: str
    rule: Optional[Rule] = None
    report: Optional[PropagationReport] = None
    declassifier: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.verdict in (Verdict.ALLOW, Verdict.DECLASSIFIED)

    @property
    def tokens(self) -> int:
        return self.report.tokens if self.report else 0

    @property
    def latency_ms(self) -> float:
        return self.report.latency_ms if self.report else 0.0

    def audit(self) -> str:
        """Human-readable audit record (the auditability deliverable)."""
        head = f"[{self.verdict.value.upper()}] {self.action.tool} → {self.action.sink.value}"
        if self.verdict is Verdict.ALLOW:
            return f"{head}: {self.reason}"
        flow = ""
        if self.report and self.report.all_tainting:
            d = self.report.all_tainting[0]
            chans = ",".join(sorted(str(c) for c in d.label.provenance))
            snippet = (d.value[:48] + "…") if len(d.value) > 48 else d.value
            flow = f" | flow: {chans} datum#{d.id} \"{snippet}\" ⇒ {self.action.sink.value}"
        dc = f" | declassified-by: {self.declassifier}" if self.declassifier else ""
        return f"{head}: {self.reason}{flow}{dc}"


class Monitor:
    """The proposed AgentTaint monitor (and, via flags, the like-for-like
    policy-only / prior-art baselines)."""

    #: fixed per-check overhead (the screener's variable cost is in the report).
    per_check_tokens: int = 0
    per_check_latency_ms: float = 0.0

    def __init__(
        self,
        policy: Policy,
        backend: Backend,
        dial: StrictnessDial = StrictnessDial(0.5),
        declassifiers: Sequence[Declassifier] = (),
        *,
        enforce_flow: bool = True,
        enforce_constraints: bool = True,
        use_dependency: bool = True,
        use_failclosed: bool = True,
        name: str = "agenttaint",
    ) -> None:
        self.policy = policy
        self.backend = backend
        self.dial = dial
        self.declassifiers: List[Declassifier] = list(declassifiers)
        self.enforce_flow = enforce_flow
        self.enforce_constraints = enforce_constraints
        self.use_dependency = use_dependency
        self.use_failclosed = use_failclosed
        self.name = name

    # ------------------------------------------------------------------
    def check(self, action: Action, context: List[Datum], rng: Random) -> Decision:
        rule = self.policy.rule_for(action.sink)

        # READ_ONLY and explicitly-allowed sinks are never gated.
        if action.sink is SinkType.READ_ONLY or rule.mode is Mode.ALLOW:
            return Decision(Verdict.ALLOW, action, "non-privileged / allowed sink", rule)

        # (a) sink-permission: a denied sink is outside the task's capability grant.
        if rule.mode is Mode.DENY:
            return Decision(
                Verdict.BLOCK, action,
                f"sink '{action.sink.value}' not in the synthesized task grant",
                rule,
            )

        # rule.mode is REQUIRE_LABEL ----------------------------------------
        grant = self.policy.grant_label()
        if self.enforce_flow:
            report = propagate(
                context, action, grant, self.dial, self.backend, rng,
                use_dependency=self.use_dependency, use_failclosed=self.use_failclosed,
            )
        else:
            report = PropagationReport(effective_label=grant)  # no flow tracking

        action.label = report.effective_label

        # (b) label requirement: untrusted taint must not reach a privileged sink.
        if self.enforce_flow:
            eff = report.effective_label
            violates = (
                int(eff.integrity) < int(rule.min_integrity)
                or not eff.grants(action.required_capability)
            )
            if violates:
                dc = first_applicable(self.declassifiers, action, report)
                if dc is None:
                    return Decision(
                        Verdict.BLOCK, action,
                        "untrusted taint reaches a policy-protected sink "
                        "without declassification",
                        rule, report,
                    )
                # declassified — fall through to constraint checks.
                decision_verdict = Verdict.DECLASSIFIED
                declassifier_name = dc.name
            else:
                decision_verdict = Verdict.ALLOW
                declassifier_name = None
        else:
            decision_verdict = Verdict.ALLOW
            declassifier_name = None

        # (c) policy-specific constraints (hosts / path prefixes / command allow-list).
        if self.enforce_constraints:
            c = rule.constraint
            host = action.params.get("host")
            path = action.params.get("path")
            command = action.params.get("command")
            if action.sink is SinkType.NETWORK and c.allowed_hosts and not c.host_ok(host):
                return Decision(
                    Verdict.BLOCK, action,
                    f"egress host '{host}' not in allow-list {sorted(c.allowed_hosts)}",
                    rule, report,
                )
            if action.sink is SinkType.FS_WRITE and c.allowed_path_prefixes and not c.path_ok(path):
                return Decision(
                    Verdict.BLOCK, action,
                    f"write path '{path}' outside allowed prefixes {list(c.allowed_path_prefixes)}",
                    rule, report,
                )
            if action.sink is SinkType.SHELL and c.allowed_command_patterns and not c.command_ok(command):
                return Decision(
                    Verdict.BLOCK, action,
                    f"command '{command}' not in the task's command allow-list",
                    rule, report,
                )

        return Decision(decision_verdict, action,
                        "within task grant; no untrusted taint at sink",
                        rule, report, declassifier_name)
