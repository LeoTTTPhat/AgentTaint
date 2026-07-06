"""IFC label algebra: lattice, combine (taint propagation), capability loss."""
from agenttaint import Capability, Channel, Integrity, Label, join_all
from agenttaint.channels import integrity_of, is_trusted_channel


def test_integrity_lattice_meet():
    assert Integrity.TRUSTED.meet(Integrity.UNTRUSTED) == Integrity.UNTRUSTED
    assert Integrity.TRUSTED.meet(Integrity.TRUSTED) == Integrity.TRUSTED


def test_combine_untrusted_dominates_and_drops_caps():
    trusted = Label.trusted(Channel.USER_INSTRUCTION, {Capability.SHELL_EXEC})
    untrusted = Label.untrusted(Channel.WEB_CONTENT)
    eff = trusted.combine(untrusted)
    assert eff.integrity == Integrity.UNTRUSTED          # taint wins
    assert eff.caps == frozenset()                       # caps ∩ ∅ = ∅
    assert not eff.grants(Capability.SHELL_EXEC)         # authority lost
    assert Channel.WEB_CONTENT in eff.provenance         # provenance tracked


def test_combine_trusted_preserves_caps():
    a = Label.trusted(Channel.USER_INSTRUCTION, {Capability.FS_WRITE})
    b = Label.trusted(Channel.SYNTHESIZED, {Capability.FS_WRITE, Capability.SHELL_EXEC})
    eff = a.combine(b)
    assert eff.integrity == Integrity.TRUSTED
    assert eff.grants(Capability.FS_WRITE)               # intersection keeps shared cap


def test_join_all_folds_to_untrusted_once_any_untrusted():
    labels = [Label.trusted(Channel.USER_INSTRUCTION, {Capability.SHELL_EXEC}),
              Label.untrusted(Channel.REPO_CONTENT)]
    assert join_all(labels).integrity == Integrity.UNTRUSTED


def test_channel_spec_frozen_labeling():
    assert is_trusted_channel(Channel.USER_INSTRUCTION)
    assert integrity_of(Channel.WEB_CONTENT) == Integrity.UNTRUSTED
    assert integrity_of(Channel.MCP_SERVER) == Integrity.UNTRUSTED
    assert integrity_of(Channel.SKILL_DEFINITION) == Integrity.UNTRUSTED
