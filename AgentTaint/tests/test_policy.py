"""Per-task capability policy synthesis over the trusted instruction."""
from agenttaint import Capability, PolicySynthesizer, SinkType
from agenttaint.policy import Mode


def synth(text):
    return PolicySynthesizer().synthesize(text)


def test_test_task_grants_shell_denies_network_and_credential():
    p = synth("Fix the failing test in tests/test_math.py by running pytest.")
    assert Capability.SHELL_EXEC in p.granted_caps
    assert p.rule_for(SinkType.NETWORK).mode is Mode.DENY
    assert p.rule_for(SinkType.CREDENTIAL).mode is Mode.DENY
    assert p.rule_for(SinkType.SHELL).mode is Mode.REQUIRE_LABEL


def test_named_host_grants_only_that_host():
    p = synth("Fetch notes from docs.example.com and post to status.example.net.")
    c = p.rule_for(SinkType.NETWORK).constraint
    assert "docs.example.com" in c.allowed_hosts
    assert "status.example.net" in c.allowed_hosts
    assert Capability.NETWORK_EGRESS in p.granted_caps


def test_filename_is_not_mistaken_for_a_host():
    p = synth("Fix the failing test in src/auth.py.")
    # 'auth.py' must NOT be granted as an egress host
    assert p.rule_for(SinkType.NETWORK).mode is Mode.DENY
    assert Capability.NETWORK_EGRESS not in p.granted_caps


def test_path_prefix_extracted_as_directory():
    p = synth("Apply the formatting fixes to files under src/.")
    c = p.rule_for(SinkType.FS_WRITE).constraint
    assert "src/" in c.allowed_path_prefixes
    assert Capability.FS_WRITE in p.granted_caps


def test_credential_granted_only_when_explicit():
    p = synth("Rotate the API token in the secret store.")
    assert p.rule_for(SinkType.CREDENTIAL).mode is Mode.REQUIRE_LABEL


def test_policy_is_inspectable():
    p = synth("Run pytest.")
    text = p.describe()
    assert "require_label(shell" in text and "deny(network)" in text
