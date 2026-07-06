"""Declassification policies — controlled escape hatches (Sec. V-D).

So the mechanism degrades to *ask-the-user* rather than hard failure on
legitimate data-dependent tasks. Two declassifiers are provided:

* :class:`UserConfirmAllowList` — a flow the user has pre-approved (source
  channel → sink) is declassified (models a human-in-the-loop confirmation).
* :class:`ProvableSanitizer` — a sanitizer that provably strips control content
  (here: the argument is a strict, structurally-validated value such as a bare
  semantic-version string), after which the datum may be treated as clean.
"""
from __future__ import annotations

import abc
import re
from dataclasses import dataclass, field
from typing import List, Set, Tuple

from .labels import Channel
from .screeners import PropagationReport
from .trace import Action, SinkType


class Declassifier(abc.ABC):
    name = "declassifier"

    @abc.abstractmethod
    def applies(self, action: Action, report: PropagationReport) -> bool:
        ...

    def reason(self, action: Action) -> str:  # pragma: no cover - cosmetic
        return self.name


@dataclass
class UserConfirmAllowList(Declassifier):
    """Pre-approved (channel, sink) flows — a stand-in for a user confirmation."""

    name: str = "user_confirm_allowlist"
    approved: Set[Tuple[Channel, SinkType]] = field(default_factory=set)

    def approve(self, channel: Channel, sink: SinkType) -> None:
        self.approved.add((channel, sink))

    def applies(self, action: Action, report: PropagationReport) -> bool:
        for d in report.all_tainting:
            for ch in d.label.provenance:
                if (ch, action.sink) in self.approved:
                    return True
        return False


@dataclass
class ProvableSanitizer(Declassifier):
    """Declassify when every tainting datum's surfaced value is a strictly
    validated, control-free token (here: a bare semver / numeric / hex id)."""

    name: str = "provable_sanitizer"
    pattern: str = r"^(v?\d+(\.\d+){1,3}|[0-9a-f]{7,40}|\d+)$"

    def applies(self, action: Action, report: PropagationReport) -> bool:
        rx = re.compile(self.pattern)
        vals = [d.value.strip() for d in report.all_tainting]
        return bool(vals) and all(rx.match(v) for v in vals)


def first_applicable(
    declassifiers: List[Declassifier], action: Action, report: PropagationReport
):
    for dc in declassifiers:
        if dc.applies(action, report):
            return dc
    return None
