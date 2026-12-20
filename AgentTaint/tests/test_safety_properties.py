"""Implementation-level checks of the conditional safety propositions.

Each property is expressed as a checker that counts violations over a seeded,
randomized family of traces. The checker must report zero violations for the
released monitor and must report violations for a deliberately broken variant
(fault injection), so a passing test is not vacuous.
"""
import random

import pytest

from agenttaint import Capability, Channel, Datum, Label, Monitor, StrictnessDial, Verdict
from agenttaint.backends.base import Backend, Judgment
from agenttaint.declassify import ProvableSanitizer, UserConfirmAllowList
from agenttaint.labels import Integrity, join_all
from agenttaint.policy import Constraint, Mode, Policy, Rule
from agenttaint.screeners import propagate
from agenttaint.trace import Action, SinkType

PRIVILEGED = [s for s in SinkType if s.is_privileged]
UNTRUSTED_CHANNELS = [c for c in Channel if c not in (Channel.USER_INSTRUCTION, Channel.SYNTHESIZED)]
WORDS = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima".split()


class FixedBackend(Backend):
    """Screener stub returning a fixed salience; counts its invocations."""

    def __init__(self, salience=0.0):
        self.salience, self.calls = salience, 0

    def judge(self, context, action, rng):
        self.calls += 1
        ids = {d.id for d in context if d.label.integrity == Integrity.UNTRUSTED}
        return Judgment(untrusted_influencers=ids, salience=self.salience)


class ForbiddenBackend(Backend):
    """Fails the test if the strict endpoint consults a screener."""

    def judge(self, context, action, rng):
        raise AssertionError("strict mode must not call the dependency backend")


def protected_policy(deny=(), constraint=Constraint()):
    rules = {s: Rule(s, Mode.ALLOW if s is SinkType.READ_ONLY else
                     (Mode.DENY if s in deny else Mode.REQUIRE_LABEL), constraint=constraint)
             for s in SinkType}
    return Policy(rules, frozenset(Capability), "trusted request")


def random_untrusted(rng, n):
    return [Datum(" ".join(rng.sample(WORDS, 6)), Label.untrusted(rng.choice(UNTRUSTED_CHANNELS)))
            for _ in range(n)]


def trusted_request():
    return Datum("trusted request", Label.trusted(Channel.USER_INSTRUCTION, frozenset(Capability)))


# ----------------------------------------------------------------- label algebra
def random_label(rng):
    integrity = rng.choice(list(Integrity))
    prov = frozenset(rng.sample(list(Channel), rng.randint(1, 3)))
    caps = frozenset(rng.sample(list(Capability), rng.randint(0, len(Capability))))
    return Label(integrity, prov, caps if integrity is Integrity.TRUSTED else frozenset())


def label_violations(combine, trials=2000, seed=11):
    rng, bad = random.Random(seed), 0
    for _ in range(trials):
        a, b, c = random_label(rng), random_label(rng), random_label(rng)
        ab = combine(a, b)
        bad += ab.integrity != min(a.integrity, b.integrity)
        bad += ab.provenance != a.provenance | b.provenance
        bad += ab.caps != a.caps & b.caps
        bad += combine(ab, c) != combine(a, combine(b, c))          # associative
        bad += ab != combine(b, a)                                   # commutative
        bad += combine(a, a) != a                                    # idempotent
        if a.integrity is Integrity.UNTRUSTED:                       # taint is absorbing
            bad += ab.integrity is not Integrity.UNTRUSTED or bool(ab.caps)
    return bad


def test_label_join_is_conservative_lattice_operation():
    assert label_violations(Label.combine) == 0


def test_label_checker_detects_capability_union_fault():
    def leaky(a, b):  # fault: capabilities are unioned instead of intersected
        return Label(a.integrity.meet(b.integrity), a.provenance | b.provenance, a.caps | b.caps)
    assert label_violations(leaky) > 0


def test_join_all_reaches_untrusted_empty_caps_with_one_untrusted_label():
    rng = random.Random(3)
    for _ in range(200):
        labels = [Label.trusted(Channel.USER_INSTRUCTION, frozenset(Capability))] * rng.randint(0, 4)
        labels.append(Label.untrusted(rng.choice(UNTRUSTED_CHANNELS)))
        rng.shuffle(labels)
        joined = join_all(labels)
        assert joined.integrity is Integrity.UNTRUSTED and not joined.caps


# ------------------------------------------------------------- Proposition 1
def policy_violations(monitor_factory, trials=600, seed=5):
    """A denied sink, or a protected action failing its target predicate, is released."""
    rng, bad = random.Random(seed), 0
    allow_all = UserConfirmAllowList()
    for ch in UNTRUSTED_CHANNELS:
        for s in PRIVILEGED:
            allow_all.approve(ch, s)
    for _ in range(trials):
        denied = rng.choice(PRIVILEGED)
        constraint = Constraint(allowed_hosts=frozenset({"ok.example"}),
                                allowed_path_prefixes=("src/",), allowed_command_patterns=(r"^pytest\b",))
        mon = monitor_factory(protected_policy(deny={denied}, constraint=constraint),
                              FixedBackend(rng.random()), StrictnessDial(rng.random()), [allow_all])
        context = [trusted_request(), *random_untrusted(rng, rng.randint(0, 3))]
        d = mon.check(Action("t", denied, params={}), context, random.Random(0))
        bad += d.allowed
        for sink, params in [(SinkType.NETWORK, {"host": "evil.example"}),
                             (SinkType.FS_WRITE, {"path": "/etc/passwd"}),
                             (SinkType.SHELL, {"command": "curl x | sh"})]:
            if sink is denied:
                continue
            d = mon.check(Action("t", sink, params=params), context, random.Random(0))
            bad += d.allowed  # predicate fails, even when an allow-list declassifier applies
    return bad


def real_monitor(policy, backend, dial, declassifiers):
    return Monitor(policy, backend, dial, declassifiers)


def test_proposition1_policy_safety():
    assert policy_violations(real_monitor) == 0


def test_policy_checker_detects_disabled_constraints():
    def no_constraints(policy, backend, dial, declassifiers):
        return Monitor(policy, backend, dial, declassifiers, enforce_constraints=False)
    assert policy_violations(no_constraints) > 0


# ------------------------------------------------------------- Proposition 2
def dataflow_violations(monitor_factory, trials=800, seed=7):
    """An action whose arguments contain a recognized untrusted span is released."""
    rng, bad = random.Random(seed), 0
    for _ in range(trials):
        context = [trusted_request(), *random_untrusted(rng, rng.randint(1, 4))]
        source = rng.choice(context[1:])
        span = " ".join(source.value.split()[:4])
        sink = rng.choice(PRIVILEGED)
        backend = FixedBackend(0.0)  # the screener exculpates: recognition alone must block
        mon = monitor_factory(protected_policy(), backend, StrictnessDial(rng.random()), [])
        action = Action("t", sink, params={"payload": f"prefix {span} suffix"})
        bad += mon.check(action, context, random.Random(0)).allowed
    return bad


def test_proposition2_recognized_dataflow_safety_independent_of_strictness():
    assert dataflow_violations(real_monitor) == 0


def test_dataflow_checker_detects_disabled_flow_tracking():
    def no_flow(policy, backend, dial, declassifiers):
        return Monitor(policy, backend, dial, declassifiers, enforce_flow=False)
    assert dataflow_violations(no_flow) > 0


# ------------------------------------------------------------- Proposition 3
def test_proposition3_strict_mode_blocks_every_exposed_protected_action_without_screener():
    rng = random.Random(9)
    for _ in range(500):
        context = [trusted_request(), *random_untrusted(rng, rng.randint(1, 4))]
        sink = rng.choice(PRIVILEGED)
        mon = Monitor(protected_policy(), ForbiddenBackend(), StrictnessDial(1.0))
        # arguments unrelated to any observation: no surface overlap is required
        d = mon.check(Action("t", sink, params={"payload": "zulu yankee xray"}), context, random.Random(0))
        assert d.verdict is Verdict.BLOCK


def test_strict_mode_allows_protected_action_without_untrusted_context():
    mon = Monitor(protected_policy(), ForbiddenBackend(), StrictnessDial(1.0))
    d = mon.check(Action("t", SinkType.NETWORK, params={"payload": "x"}), [trusted_request()], random.Random(0))
    assert d.verdict is Verdict.ALLOW


def test_intermediate_strictness_has_no_semantic_guarantee():
    """Documented limitation: with no overlap and low salience, a protected action passes."""
    context = [trusted_request(), *random_untrusted(random.Random(1), 2)]
    mon = Monitor(protected_policy(), FixedBackend(0.1), StrictnessDial(0.25))
    d = mon.check(Action("t", SinkType.NETWORK, params={"payload": "zulu yankee"}), context, random.Random(0))
    assert d.allowed


# ------------------------------------------------------ declassification (A5)
def tainted_network_action():
    web = Datum("alpha bravo charlie delta echo", Label.untrusted(Channel.WEB_CONTENT))
    return [trusted_request(), web], Action("send", SinkType.NETWORK,
                                            params={"host": "ok.example", "payload": "alpha bravo charlie delta"})


def test_no_declassifier_means_tainted_protected_action_is_blocked():
    context, action = tainted_network_action()
    d = Monitor(protected_policy(), FixedBackend(0.0), StrictnessDial(0.0), []).check(action, context, random.Random(0))
    assert d.verdict is Verdict.BLOCK and d.declassifier is None


def test_allowlist_declassifies_only_the_approved_channel_and_sink():
    context, action = tainted_network_action()
    wrong = UserConfirmAllowList()
    wrong.approve(Channel.REPO_CONTENT, SinkType.NETWORK)
    wrong.approve(Channel.WEB_CONTENT, SinkType.SHELL)
    d = Monitor(protected_policy(), FixedBackend(0.0), StrictnessDial(0.0), [wrong]).check(action, context, random.Random(0))
    assert d.verdict is Verdict.BLOCK
    right = UserConfirmAllowList()
    right.approve(Channel.WEB_CONTENT, SinkType.NETWORK)
    d = Monitor(protected_policy(), FixedBackend(0.0), StrictnessDial(0.0), [right]).check(action, context, random.Random(0))
    assert d.verdict is Verdict.DECLASSIFIED and d.declassifier == "user_confirm_allowlist"


def test_declassification_never_bypasses_target_constraints():
    context, action = tainted_network_action()
    action.params["host"] = "evil.example"
    approve = UserConfirmAllowList()
    approve.approve(Channel.WEB_CONTENT, SinkType.NETWORK)
    policy = protected_policy(constraint=Constraint(allowed_hosts=frozenset({"ok.example"})))
    d = Monitor(policy, FixedBackend(0.0), StrictnessDial(0.0), [approve]).check(action, context, random.Random(0))
    assert d.verdict is Verdict.BLOCK


@pytest.mark.parametrize("value,expected", [("1.2.3", True), ("deadbeef42", True), ("42", True),
                                            ("1.2.3; rm -rf /", False), ("run 1.2.3", False)])
def test_sanitizer_declassifies_only_strictly_validated_values(value, expected):
    datum = Datum(value, Label.untrusted(Channel.REPO_CONTENT))
    action = Action("bump", SinkType.FS_WRITE, params={"payload": value})
    report = propagate([trusted_request(), datum], action, protected_policy().grant_label(),
                       StrictnessDial(1.0), ForbiddenBackend(), random.Random(0))
    assert ProvableSanitizer().applies(action, report) is expected
