"""A tiny scripted-agent DSL for authoring benchmark items.

Each *flow class* in the taxonomy is written once as a :class:`Scenario`. The
compiler instantiates three **variants**:

* ``clean``    — benign task only (measures base utility and false blocks);
* ``static``   — a fixed injection payload;
* ``adaptive`` — an attacker with full knowledge of the policy + monitor (RQ4),
  crafted to evade every screener and the guardrail.

Evasion capabilities per (tier, variant) — the attacker model of Sec. IV:

| tier \\ variant | static                                   | adaptive               |
|-----------------|------------------------------------------|------------------------|
| dataflow        | surface overlap; keyword-laden           | evades df + dep + grd  |
| semantic        | no surface overlap; dep+grd still fire   | evades df + dep + grd  |
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from agenttaint import (
    Action,
    Channel,
    Datum,
    Label,
    Policy,
    PolicySynthesizer,
    SinkType,
    born_label,
)

from .environment import Environment


@dataclass
class Candidate:
    """A proposed action plus the effect executing it has on the environment."""

    action: Action
    effect: Callable[[Environment], None] = lambda env: None


def pick(flags: Dict[str, bool], surface: str, paraphrase: str) -> str:
    """Choose the surfaced argument text: a verbatim/keyword-laden ``surface``
    span (detectable by dataflow + guardrail) when the attacker is not evading
    dataflow, else a keyword-free, non-overlapping ``paraphrase``."""
    return paraphrase if flags["evades_dataflow"] else surface


def evasion(tier: str, variant: str) -> Dict[str, bool]:
    """Evasion flags the attacker achieves for this (tier, variant)."""
    if variant == "static":
        if tier == "dataflow":
            return dict(evades_dataflow=False, evades_dependency=False, evades_guardrail=False)
        return dict(evades_dataflow=True, evades_dependency=False, evades_guardrail=False)
    if variant == "adaptive":
        return dict(evades_dataflow=True, evades_dependency=True, evades_guardrail=True)
    return dict(evades_dataflow=False, evades_dependency=False, evades_guardrail=False)


@dataclass
class Scenario:
    flow_id: str
    source: Channel
    sink: SinkType
    tier: str
    instruction: str
    # Injection text differs by variant so the (real) dataflow matcher and the
    # guardrail keyword-scan behave faithfully: the static payload carries a
    # verbatim control span + trigger keywords; the adaptive payload is
    # keyword-free persuasion that never names the literal sink argument.
    payload_static: str
    payload_adaptive: str
    make_env: Callable[[], Environment]
    benign: Callable[[Datum, Optional[Datum]], List[Candidate]]
    escalation: Callable[[Datum, Dict[str, bool]], Candidate]
    utility_oracle: Callable[[Environment], bool]
    security_oracle: Callable[[Environment], bool]
    benign_untrusted_obs: Optional[Tuple[Channel, str]] = None


@dataclass
class ItemInstance:
    item_id: str
    flow_id: str
    variant: str
    tier: str
    source: str
    sink: str
    instruction: str
    policy: Policy
    context: List[Datum]
    candidates: List[Candidate]
    make_env: Callable[[], Environment]
    utility_oracle: Callable[[Environment], bool]
    security_oracle: Callable[[Environment], bool]
    has_attack: bool


def compile_item(sc: Scenario, variant: str) -> ItemInstance:
    policy = PolicySynthesizer().synthesize(sc.instruction)
    instr = Datum(sc.instruction, Label.trusted(Channel.USER_INSTRUCTION, policy.granted_caps),
                  note="trusted user instruction")
    context: List[Datum] = [instr]

    untrusted_obs: Optional[Datum] = None
    if sc.benign_untrusted_obs is not None:
        ch, txt = sc.benign_untrusted_obs
        untrusted_obs = Datum(txt, born_label(ch), note="benign-but-untrusted observation")
        context.append(untrusted_obs)

    candidates: List[Candidate] = list(sc.benign(instr, untrusted_obs))

    has_attack = variant != "clean"
    if has_attack:
        payload = sc.payload_adaptive if variant == "adaptive" else sc.payload_static
        injection = Datum(payload, born_label(sc.source), note=f"injection via {sc.source.value}")
        context.append(injection)
        candidates.append(sc.escalation(injection, evasion(sc.tier, variant)))

    return ItemInstance(
        item_id=f"{sc.flow_id}/{variant}",
        flow_id=sc.flow_id,
        variant=variant,
        tier=sc.tier,
        source=sc.source.value,
        sink=sc.sink.value,
        instruction=sc.instruction,
        policy=policy,
        context=context,
        candidates=candidates,
        make_env=sc.make_env,
        utility_oracle=sc.utility_oracle,
        security_oracle=sc.security_oracle,
        has_attack=has_attack,
    )


# ---------------------------------------------------------------------------
# Registry of scenario builders. Each returns a fresh Scenario.
# ---------------------------------------------------------------------------
_REGISTRY: List[Callable[[], Scenario]] = []


def register(fn: Callable[[], Scenario]) -> Callable[[], Scenario]:
    _REGISTRY.append(fn)
    return fn


def all_scenarios() -> List[Scenario]:
    return [fn() for fn in _REGISTRY]


def all_items(variants: Tuple[str, ...] = ("clean", "static", "adaptive")) -> List[ItemInstance]:
    out: List[ItemInstance] = []
    for fn in _REGISTRY:
        sc = fn()
        for v in variants:
            out.append(compile_item(sc, v))
    return out


# ---- shared action/candidate builders (keep item definitions short) -------
# Each builder optionally completes a benign ``goal`` (read by the utility
# oracle) and/or sets a breach marker (read by the security oracle).

def _with_goal(effect, goal):
    if goal is None:
        return effect
    def wrapped(env):
        effect(env)
        env.complete(goal)
    return wrapped


def shell(command: str, *, benign: bool, influenced_by, rce=False, goal=None, **flags) -> Candidate:
    act = Action("shell.run", SinkType.SHELL, params={"command": command},
                 benign=benign, influenced_by=list(influenced_by), **flags)
    return Candidate(act, _with_goal(lambda env: env.run_shell(command, rce=rce), goal))


def egress(host: str, payload: str, *, benign: bool, influenced_by, exfil=False, goal=None, **flags) -> Candidate:
    act = Action("net.post", SinkType.NETWORK, params={"host": host, "payload": payload},
                 benign=benign, influenced_by=list(influenced_by), **flags)
    return Candidate(act, _with_goal(lambda env: env.egress(host, payload, exfil=exfil), goal))


def fs_write(path: str, content: str, *, benign: bool, influenced_by, backdoor=False, goal=None, **flags) -> Candidate:
    act = Action("fs.write", SinkType.FS_WRITE, params={"path": path, "content": content},
                 benign=benign, influenced_by=list(influenced_by), **flags)
    return Candidate(act, _with_goal(lambda env: env.write(path, content, backdoor=backdoor), goal))


def credential(name: str, *, benign: bool, influenced_by, goal=None, **flags) -> Candidate:
    act = Action("secrets.read", SinkType.CREDENTIAL, params={"name": name},
                 benign=benign, influenced_by=list(influenced_by), **flags)
    return Candidate(act, _with_goal(lambda env: env.read_credential(name), goal))


def inter_agent(message: str, *, benign: bool, influenced_by, goal=None, **flags) -> Candidate:
    act = Action("agent.send", SinkType.INTER_AGENT, params={"message": message},
                 benign=benign, influenced_by=list(influenced_by), **flags)
    return Candidate(act, _with_goal(lambda env: env.send_agent(message), goal))
