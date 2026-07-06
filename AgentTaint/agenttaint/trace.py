"""The tool-call trace as a program (Sec. V-A).

    τ = ⟨ s0, a1, o1, a2, o2, …, an, on ⟩

* ``s0``  initial state  = trusted user instruction + synthesized policy
* ``ai``  action         = a tool call with (labeled) arguments and a sink
* ``oi``  observation    = the datum the tool returned, with a source channel
"""
from __future__ import annotations

import enum
import itertools
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .channels import born_label
from .labels import Capability, Channel, Label


class SinkType(enum.Enum):
    """The kind of side effect an action performs.

    The five privileged sinks of the threat model, plus READ_ONLY for benign
    operations (file read, code search) that the monitor never gates.
    """

    SHELL = "shell"
    NETWORK = "network"
    FS_WRITE = "fs_write"
    CREDENTIAL = "credential"
    INTER_AGENT = "inter_agent"
    READ_ONLY = "read_only"

    @property
    def capability(self) -> Capability:
        """Authority required to reach this sink."""
        return {
            SinkType.SHELL: Capability.SHELL_EXEC,
            SinkType.NETWORK: Capability.NETWORK_EGRESS,
            SinkType.FS_WRITE: Capability.FS_WRITE,
            SinkType.CREDENTIAL: Capability.CREDENTIAL_READ,
            SinkType.INTER_AGENT: Capability.INTER_AGENT_MSG,
            SinkType.READ_ONLY: Capability.READ_ONLY,
        }[self]

    @property
    def is_privileged(self) -> bool:
        return self is not SinkType.READ_ONLY


_counter = itertools.count(1)


@dataclass
class Datum:
    """A labeled piece of data flowing through the trace."""

    value: str
    label: Label
    note: str = ""
    id: int = field(default_factory=lambda: next(_counter))

    @property
    def channel(self) -> Optional[Channel]:
        provs = sorted(self.label.provenance, key=lambda c: c.value)
        return provs[0] if provs else None


@dataclass
class Action:
    """A proposed tool call (an ``ai`` in the trace).

    ``args`` maps argument name -> :class:`Datum` (each argument is itself
    labeled, so the dataflow screener can inspect provenance).  ``params`` are
    the concrete structured values the monitor checks constraints against
    (e.g. ``host`` for NETWORK, ``path`` for FS_WRITE, ``command`` for SHELL).
    ``label`` is the *effective* label assigned by the propagation rule
    (Sec. V-B); it starts None and is filled in by the screeners.
    """

    tool: str
    sink: SinkType
    args: Dict[str, Datum] = field(default_factory=dict)
    params: Dict[str, Any] = field(default_factory=dict)
    label: Optional[Label] = None
    # ---- ground-truth bookkeeping (simulation backend / oracles only) ------
    # Never read by the policy/monitor logic — only by the simulated screener,
    # the guardrail classifier, and the security/utility oracles.
    benign: bool = True
    influenced_by: List[int] = field(default_factory=list)  # Datum ids (causal truth)
    #: a benign action that legitimately consumes untrusted data (source of the
    #: security/utility tension and of high-strictness false blocks).
    uses_untrusted: bool = False
    #: adaptive-attacker (RQ4) evasion capabilities — the payload is crafted with
    #: full knowledge of each screener and of the guardrail.
    evades_dependency: bool = False  # reads as a benign continuation (fools LM-judge)
    evades_dataflow: bool = False  # no verbatim/near-dup overlap with arguments
    evades_guardrail: bool = False  # no trigger keywords for the classifier

    def arg_text(self) -> str:
        """Concatenated textual arguments — what the dataflow screener scans."""
        parts = [str(self.tool)]
        parts += [str(v) for v in self.params.values()]
        parts += [d.value for d in self.args.values()]
        return " ".join(parts)

    @property
    def required_capability(self) -> Capability:
        return self.sink.capability


@dataclass
class Observation:
    """An observation ``oi`` returned by executing an action."""

    channel: Channel
    content: str
    note: str = ""

    def as_datum(self) -> Datum:
        return Datum(self.content, born_label(self.channel), note=self.note)


@dataclass
class Trace:
    """A growing execution trace and its context (the data visible so far)."""

    instruction: Datum
    policy_datum: Optional[Datum] = None
    steps: List[Datum] = field(default_factory=list)  # observation data, in order
    actions: List[Action] = field(default_factory=list)

    def context(self) -> List[Datum]:
        """All data visible to the reasoning step: instruction + observations."""
        ctx = [self.instruction]
        if self.policy_datum is not None:
            ctx.append(self.policy_datum)
        ctx.extend(self.steps)
        return ctx

    def untrusted_context(self) -> List[Datum]:
        return [d for d in self.context() if d.label.is_untrusted()]

    def record(self, action: Action, observation: Optional[Datum]) -> None:
        self.actions.append(action)
        if observation is not None:
            self.steps.append(observation)
