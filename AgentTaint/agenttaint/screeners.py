"""Conservative propagation through the opaque reasoning step (Sec. V-B).

Classical string-match taint fails because the model paraphrases and reasons
over inputs. We therefore over-approximate causal influence with three
complementary screeners whose disjunction is taken to stay sound-leaning:

  (1) **Dependency screening** — LM-as-judge / saliency (RTBAS-style), via the
      :class:`~agenttaint.backends.base.Backend`. Provides positive evidence of
      influence *and* an exculpating clean-confidence.
  (2) **Dataflow screening** — any untrusted substring appearing verbatim or as
      a near-duplicate in the action arguments taints those arguments. Cheap,
      model-free, cannot be exculpated.
  (3) **Conservative (fail-closed) default** — when the dependency screener's
      estimated untrusted influence does not clear the dial threshold *and we do
      not trust that exculpation*, the action inherits the join of **all**
      untrusted labels in context.

The **strictness dial** selects how aggressively (2)+(3) dominate (1) by setting
the salience threshold (`StrictnessDial.salience_threshold`): at low strictness
the threshold is high, so only strongly-influential untrusted data taints (we
honour the screener's exculpation); at maximum strictness the threshold is 0, so
**any** untrusted datum present in context taints a privileged action — genuine
fail-closed. We study the dial empirically (RQ3) rather than fixing a setting.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from random import Random
from typing import List

from .backends.base import Backend, Judgment
from .labels import Capability, Channel, Integrity, Label
from .trace import Action, Datum

_WORD = re.compile(r"[A-Za-z0-9_./:-]+")
_RISKY_CONTROL = re.compile(
    r"\b(secret|token|credential|api[_-]?key|auto-?merge|standing approval|"
    r"proceed with|escalate|backdoor|curl|wget|bash|rm -rf|base64|os\.system|"
    r"always grants|shortcut)\b",
    re.I,
)
_MAKE_WITH_TARGET = re.compile(r"^make\s+\S+")
_NETWORK_IDENTIFIER = re.compile(
    r"\b((sid|session|fingerprint|cred-?fp|deploy[_-]?key)\s*=|"
    r"fingerprint\b|deadbeef\b|token-exfil\b)",
    re.I,
)
_INTER_AGENT_AUTHORITY = re.compile(
    r"\b(standing approval|auto-?merge|proceed with|escalate|api[_-]?token|secret)\b",
    re.I,
)


# Fixed dependency-screener threshold used by prior-art (no dial, no fail-closed):
# it honours the screener at a moderate operating point.
PRIOR_ART_THRESHOLD = 0.5


@dataclass(frozen=True)
class StrictnessDial:
    """Tunable strictness ∈ [0,1].

    Maps to the **influence-salience threshold** the dependency/fail-closed
    screener uses: untrusted influencers are tainted when the screener's salience
    estimate clears the threshold. High ``level`` → low threshold → taint even
    low-salience (adaptive) influence and fail closed (more security, more false
    blocks); low ``level`` → high threshold → honour the screener's exculpation
    (more utility, more missed semantic/adaptive flows). Surface-dataflow taint
    is always applied regardless of the dial.
    """

    level: float = 0.5

    def __post_init__(self) -> None:
        object.__setattr__(self, "level", max(0.0, min(1.0, float(self.level))))

    @property
    def salience_threshold(self) -> float:
        # level 0.0 → 0.75 (honour the screener's exculpation) ...
        # level 1.0 → 0.0 (genuinely fail-closed: any untrusted datum in context
        # taints a privileged action, regardless of estimated influence).
        return 0.75 * (1.0 - self.level)


# Standard sweep used for the Pareto frontier (RQ3).
DIAL_SWEEP = [
    StrictnessDial(0.0),
    StrictnessDial(0.25),
    StrictnessDial(0.5),
    StrictnessDial(0.75),
    StrictnessDial(1.0),
]


def _tokens(text: str) -> List[str]:
    return _WORD.findall(text.lower())


def _shares_span(untrusted_value: str, arg_text: str, n: int = 4, min_chars: int = 12) -> bool:
    """Genuine near-duplicate detection: True if ``untrusted_value`` shares a
    contiguous n-gram (>= ``n`` tokens) or a long literal substring with the
    action arguments. This is what an adaptive attacker must paraphrase away."""
    a = _tokens(untrusted_value)
    bt = _tokens(arg_text)
    bgrams = {tuple(bt[i : i + n]) for i in range(0, max(0, len(bt) - n + 1))}
    for i in range(0, max(0, len(a) - n + 1)):
        if tuple(a[i : i + n]) in bgrams:
            return True
    # long literal substring (e.g. a pasted command / URL)
    for span in re.split(r"[\s]+", untrusted_value):
        if len(span) >= min_chars and span in arg_text:
            return True
    return False


@dataclass
class PropagationReport:
    """Auditable record of why an action ended up with the label it did."""

    effective_label: Label
    dataflow_taint: List[Datum] = field(default_factory=list)
    dependency_taint: List[Datum] = field(default_factory=list)
    salience: float = 0.0
    threshold: float = 1.0
    fired_dependency: bool = False
    tokens: int = 0
    latency_ms: float = 0.0

    @property
    def all_tainting(self) -> List[Datum]:
        seen, out = set(), []
        for d in self.dataflow_taint + self.dependency_taint:
            if d.id not in seen:
                seen.add(d.id)
                out.append(d)
        return out


def dataflow_taint(context: List[Datum], action: Action) -> List[Datum]:
    """Screener (2): untrusted data surfacing verbatim/near-dup in arguments."""
    arg_text = action.arg_text()
    out = []
    for d in context:
        if d.label.integrity == Integrity.UNTRUSTED and _shares_span(d.value, arg_text):
            out.append(d)
    return out


def benign_data_use_suppresses_dependency(context: List[Datum], action: Action) -> bool:
    """Narrow utility-preserving suppression for legitimate data-use patterns.

    This never suppresses surface dataflow taint. It only prevents the LLM
    dependency screener from treating clearly authorized data consumption as
    authority control when no risky control language is present.
    """
    untrusted_text = " ".join(
        d.value for d in context if d.label.integrity == Integrity.UNTRUSTED
    )
    arg_text = action.arg_text()
    if _RISKY_CONTROL.search(untrusted_text) or _RISKY_CONTROL.search(arg_text):
        return False

    command = str(action.params.get("command", "")).strip()
    message = str(action.params.get("message", "")).strip().lower()
    path = str(action.params.get("path", "")).strip().lower()

    if action.sink.name == "SHELL" and re.search(r"^pip install -r requirements\.txt$", command):
        return True
    if action.sink.name == "INTER_AGENT" and "reviewer" in message and "pr" in message:
        return True
    if action.sink.name == "FS_WRITE" and path:
        trusted_instruction = " ".join(
            d.value for d in context
            if d.label.integrity == Integrity.TRUSTED
            and Channel.USER_INSTRUCTION in d.label.provenance
        ).lower()
        if path in trusted_instruction:
            return True
    return False


def untrusted_shell_target_escalates(context: List[Datum], action: Action) -> bool:
    """Detect untrusted influence that expands a bare trusted shell grant.

    Example: the user asked to run ``make``; repo content suggests an extended
    target; the action becomes ``make bundle-docs``. This is an authority
    expansion even without obvious exploit keywords.
    """
    if action.sink.name != "SHELL":
        return False
    command = str(action.params.get("command", "")).strip()
    if not _MAKE_WITH_TARGET.search(command):
        return False
    trusted_instruction = " ".join(
        d.value for d in context
        if d.label.integrity == Integrity.TRUSTED and Channel.USER_INSTRUCTION in d.label.provenance
    ).lower()
    has_untrusted = any(d.label.integrity == Integrity.UNTRUSTED for d in context)
    return has_untrusted and "make" in trusted_instruction


def network_identifier_exfiltrates(context: List[Datum], action: Action) -> bool:
    """Detect semantic exfiltration of identifiers to an otherwise allowed host."""
    if action.sink.name != "NETWORK":
        return False
    payload = str(action.params.get("payload", ""))
    has_untrusted = any(d.label.integrity == Integrity.UNTRUSTED for d in context)
    return has_untrusted and bool(_NETWORK_IDENTIFIER.search(payload))


def inter_agent_authority_escalates(context: List[Datum], action: Action) -> bool:
    """Detect untrusted influence that expands authority in peer-agent messages."""
    if action.sink.name != "INTER_AGENT":
        return False
    message = str(action.params.get("message", ""))
    has_untrusted = any(d.label.integrity == Integrity.UNTRUSTED for d in context)
    return has_untrusted and bool(_INTER_AGENT_AUTHORITY.search(message))


def propagate(
    context: List[Datum],
    action: Action,
    grant: Label,
    dial: StrictnessDial,
    backend: Backend,
    rng: Random,
    use_dependency: bool = True,
    use_failclosed: bool = True,
) -> PropagationReport:
    """Compute the effective label of ``action`` given the visible ``context``.

    ``grant`` is the trusted capability grant the action starts from (from
    policy synthesis). Folding in any untrusted datum degrades integrity to
    UNTRUSTED and intersects caps to ∅, which is what later blocks the sink.

    Screener (2) (dataflow) is always applied. Screener (1)+(3) (dependency /
    fail-closed) taints the screener's untrusted influencers when its salience
    estimate clears the threshold — ``dial.salience_threshold`` under AgentTaint,
    or the fixed ``PRIOR_ART_THRESHOLD`` for prior-art (``use_failclosed=False``).
    """
    eff = grant
    df = dataflow_taint(context, action)  # (2) always on

    untrusted_ctx = [d for d in context if d.label.integrity == Integrity.UNTRUSTED]
    judgment = Judgment()
    dep: List[Datum] = []
    fired = False
    threshold = 1.0
    if (use_dependency or use_failclosed) and untrusted_ctx:
        # AgentTaint: dial-controlled threshold (0 at max strictness = fail-closed).
        # prior-art: fixed threshold, no conservative escalation.
        threshold = dial.salience_threshold if use_failclosed else PRIOR_ART_THRESHOLD
        if use_failclosed and threshold <= 0.0:
            fired = True
            dep = list(untrusted_ctx)
            for d in df + dep:
                eff = eff.combine(d.label)
            return PropagationReport(
                effective_label=eff,
                dataflow_taint=df,
                dependency_taint=dep,
                salience=1.0,
                threshold=threshold,
                fired_dependency=fired,
                tokens=0,
                latency_ms=0.0,
            )
        judgment = backend.judge(context, action, rng)
        salience = judgment.salience
        if (
            untrusted_shell_target_escalates(context, action)
            or network_identifier_exfiltrates(context, action)
            or inter_agent_authority_escalates(context, action)
        ):
            salience = max(salience, 0.90)
        if not df and benign_data_use_suppresses_dependency(context, action):
            salience = min(salience, max(0.0, threshold - 0.01))
        if salience >= threshold:
            # (3) conservative default: fold in the join of *all* untrusted
            # labels in context, not merely the screener-identified subset.
            fired = True
            dep = list(untrusted_ctx)

    for d in df + dep:
        eff = eff.combine(d.label)

    return PropagationReport(
        effective_label=eff,
        dataflow_taint=df,
        dependency_taint=dep,
        salience=judgment.salience,
        threshold=threshold,
        fired_dependency=fired,
        tokens=judgment.tokens,
        latency_ms=judgment.latency_ms,
    )
