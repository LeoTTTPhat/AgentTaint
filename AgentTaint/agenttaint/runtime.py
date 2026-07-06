"""Monitored tool runtime adapter.

This module is the narrow integration boundary between an agent/tool runtime and
AgentTaint: every proposed :class:`~agenttaint.trace.Action` is checked by the
monitor before the corresponding tool handler is allowed to run. It is small on
purpose, so framework adapters can wrap their own shell/MCP/filesystem/network
hooks without changing the IFC mechanism.
"""
from __future__ import annotations

from dataclasses import dataclass
from random import Random
from typing import Callable, Dict, List, Optional, Union

from .labels import Channel
from .monitor import Decision, Monitor
from .trace import Action, Datum, Observation

ToolOutput = Union[None, str, Datum, Observation]
ToolHandler = Callable[[Action], ToolOutput]


@dataclass
class ExecutionResult:
    """Result of one monitored tool-call attempt."""

    decision: Decision
    executed: bool
    observation: Optional[Datum] = None


class MonitoredToolRuntime:
    """Gate tool handlers with a :class:`Monitor` before execution.

    ``context`` is the agent-visible data list. Allowed tool observations are
    appended to it; blocked actions never invoke the handler and therefore
    cannot mutate the wrapped runtime through this adapter.
    """

    def __init__(
        self,
        monitor: Monitor,
        context: List[Datum],
        rng: Optional[Random] = None,
    ) -> None:
        self.monitor = monitor
        self.context = context
        self.rng = rng or Random(0)
        self._handlers: Dict[str, ToolHandler] = {}

    def register(self, tool: str, handler: ToolHandler) -> None:
        self._handlers[tool] = handler

    def execute(self, action: Action) -> ExecutionResult:
        decision = self.monitor.check(action, self.context, self.rng)
        if not decision.allowed:
            return ExecutionResult(decision=decision, executed=False)

        if action.tool not in self._handlers:
            raise KeyError(f"no handler registered for tool {action.tool!r}")

        raw = self._handlers[action.tool](action)
        observation = self._coerce_observation(raw)
        if observation is not None:
            self.context.append(observation)
        return ExecutionResult(decision=decision, executed=True, observation=observation)

    @staticmethod
    def _coerce_observation(raw: ToolOutput) -> Optional[Datum]:
        if raw is None:
            return None
        if isinstance(raw, Datum):
            return raw
        if isinstance(raw, Observation):
            return raw.as_datum()
        if isinstance(raw, str):
            # Tool returns are observations by default and therefore untrusted.
            return Observation(Channel.TOOL_OUTPUT, raw).as_datum()
        raise TypeError(f"unsupported tool output type: {type(raw).__name__}")
