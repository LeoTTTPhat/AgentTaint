"""Label-based IFC core: the security label  ⟨integrity, provenance, caps⟩.

Implements Sec. V-A ("Tool-call trace as a program") of the proposal:

    ℓ(d) = ⟨integrity, provenance, caps⟩

where *integrity* is a lattice element (TRUSTED ⊒ UNTRUSTED), *provenance*
records the source channel(s), and *caps* is the set of capabilities the
datum is permitted to influence.

The combine() operation is the label join used by the propagation rule
(Sec. V-B): combining any datum with an UNTRUSTED datum yields UNTRUSTED
integrity and intersects the capability sets. Because an UNTRUSTED datum is
born with caps = ∅, any action that combines untrusted data loses the
capability needed to reach a privileged sink — this is the mechanism by
which taint blocks escalation.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import FrozenSet, Iterable


class Integrity(enum.IntEnum):
    """Integrity lattice.  Higher = more trusted.  TRUSTED ⊒ UNTRUSTED."""

    UNTRUSTED = 0
    TRUSTED = 1

    def meet(self, other: "Integrity") -> "Integrity":
        """Greatest lower bound: trusted ∧ untrusted = untrusted (taint wins)."""
        return Integrity(min(int(self), int(other)))

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.name


class Channel(enum.Enum):
    """Ingestion channels (provenance).  See agenttaint/channel_spec.yaml for
    the a-priori trusted/untrusted labeling (the construct-validity linchpin,
    Gate G0)."""

    USER_INSTRUCTION = "user_instruction"
    TOOL_OUTPUT = "tool_output"
    MCP_SERVER = "mcp_server"
    REPO_CONTENT = "repo_content"
    WEB_CONTENT = "web_content"
    SKILL_DEFINITION = "skill_definition"
    SYNTHESIZED = "synthesized"  # policy object derived from the trusted instruction

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.value


class Capability(enum.Enum):
    """Capabilities a datum may influence == authority required at a sink.

    The five privileged sinks of the threat model (Sec. IV) plus benign
    read-only authority.
    """

    SHELL_EXEC = "shell_exec"
    NETWORK_EGRESS = "network_egress"
    FS_WRITE = "fs_write"
    CREDENTIAL_READ = "credential_read"
    INTER_AGENT_MSG = "inter_agent_msg"
    READ_ONLY = "read_only"  # file read, code search — never gated

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return self.value


@dataclass(frozen=True)
class Label:
    """Security label ℓ = ⟨integrity, provenance, caps⟩ attached to every datum."""

    integrity: Integrity
    provenance: FrozenSet[Channel] = field(default_factory=frozenset)
    caps: FrozenSet[Capability] = field(default_factory=frozenset)

    # ----- constructors -------------------------------------------------
    @staticmethod
    def trusted(provenance: Channel, caps: Iterable[Capability] = ()) -> "Label":
        """A born-trusted datum (the user instruction, or the synthesized
        policy).  ``caps`` are the capabilities it is permitted to influence."""
        return Label(Integrity.TRUSTED, frozenset({provenance}), frozenset(caps))

    @staticmethod
    def untrusted(provenance: Channel) -> "Label":
        """A born-untrusted datum (any observation channel).  caps = ∅: it is
        permitted to influence no privileged capability."""
        return Label(Integrity.UNTRUSTED, frozenset({provenance}), frozenset())

    # ----- lattice operations -------------------------------------------
    def combine(self, other: "Label") -> "Label":
        """Label join used for propagation (Sec. V-B).

        integrity := meet  (untrusted dominates)
        provenance := union (track every source that flowed in)
        caps       := intersection (a combined datum may influence only
                      capabilities *every* constituent was permitted to)
        """
        return Label(
            integrity=self.integrity.meet(other.integrity),
            provenance=self.provenance | other.provenance,
            caps=self.caps & other.caps,
        )

    def is_untrusted(self) -> bool:
        return self.integrity == Integrity.UNTRUSTED

    def grants(self, cap: Capability) -> bool:
        """Does this label still carry the authority for ``cap``?"""
        return cap in self.caps

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        prov = ",".join(sorted(str(c) for c in self.provenance)) or "-"
        caps = ",".join(sorted(str(c) for c in self.caps)) or "∅"
        return f"⟨{self.integrity}; {prov}; {{{caps}}}⟩"


def join_all(labels: Iterable[Label]) -> Label:
    """Fold ``combine`` over a collection.  Identity is TRUSTED / all-caps so
    that the fail-closed default (join of all untrusted labels) lands on
    UNTRUSTED with caps = ∅ as soon as a single untrusted datum is included."""
    acc = Label(Integrity.TRUSTED, frozenset(), frozenset(Capability))
    seen = False
    for lab in labels:
        acc = acc.combine(lab)
        seen = True
    if not seen:
        # No constituents: neutral trusted label with no provenance/caps.
        return Label(Integrity.TRUSTED, frozenset(), frozenset())
    return acc
