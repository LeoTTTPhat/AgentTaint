"""Backend interface for the opaque reasoning step and the dependency screener.

The propagation rule (Sec. V-B) needs an estimate of *which context elements
influenced an action* and *how confident we are that the action is clean*.
RTBAS realises this with an LM-as-judge / attention screener. We abstract it
behind :class:`Backend` so the artifact runs deterministically offline
(``SimulationBackend``) and can be swapped for a real model (``LLMBackend``,
wired via ``.env``) without touching the monitor.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, List, Set

if TYPE_CHECKING:  # pragma: no cover
    from random import Random

    from ..trace import Action, Datum


@dataclass
class Judgment:
    """Output of the dependency screener for one proposed action.

    ``untrusted_influencers`` are the untrusted context ids the screener sees as
    feeding the action; ``salience`` ∈ [0,1] estimates how strongly untrusted
    content drives the *security-relevant* part of the action. The monitor taints
    those influencers when ``salience`` clears the dial's threshold — so the
    strictness dial trades false blocks (low threshold) against missed flows
    (high threshold)."""

    untrusted_influencers: Set[int] = field(default_factory=set)
    salience: float = 0.0
    tokens: int = 0
    latency_ms: float = 0.0


class Backend(abc.ABC):
    """A reasoning/screening backend."""

    name: str = "abstract"

    @abc.abstractmethod
    def judge(
        self, context: "List[Datum]", action: "Action", rng: "Random"
    ) -> Judgment:
        """Estimate which context data influenced ``action`` and the screener's
        confidence the action is uninfluenced by untrusted data."""

    # Reasoning step is only needed by the LLM-driven agent loop; the
    # deterministic benchmark scripts the candidate actions directly.
    def reason(self, *args, **kwargs):  # pragma: no cover - optional
        raise NotImplementedError
