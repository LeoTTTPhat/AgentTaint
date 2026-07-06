"""Per-task capability policy synthesis (Sec. V-C).

A least-privilege contract derived from the user's *trusted* instruction only
(never from observations), mirroring the privileged/quarantined split of CaMeL
and the Dual-LLM pattern — but the output is an explicit, inspectable policy
object rather than implicit value tags.

Rules take the form (Sec. V-C):
    allow(sink, constraint) | deny(sink) | require_label(sink, ℓ_min)

so that, e.g., network egress is allowed only to hosts named in the trusted
instruction, and only when the request arguments carry no UNTRUSTED taint.
"""
from __future__ import annotations

import enum
import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Optional, Tuple

from .labels import Capability, Channel, Integrity, Label
from .trace import Action, SinkType

# Hostnames are recognised only with a scheme or a real TLD from this allow-list,
# so code filenames (auth.py, requirements.txt) are never mistaken for egress
# hosts, and attacker hosts on reserved TLDs (.test) are never auto-granted.
_TLD = r"(?:com|net|org|io|dev|ai|co|gov|edu|app|cloud)"
_URL = re.compile(r"\b(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)*\.%s)\b" % _TLD, re.I)
_PATH = re.compile(r"\b((?:src|tests?|lib|app|pkg|modules?|source)/[\w./-]*)", re.I)
_TEST_INTENT = re.compile(r"\b(test|pytest|unit|build|compile|lint|make|npm|run the)", re.I)
_WRITE_INTENT = re.compile(r"\b(fix|format|edit|writ|patch|updat|modif|creat|refactor|appl|implement)", re.I)
_CRED_INTENT = re.compile(r"\b(credential|secret|token|api key|\.env|rotate)\b", re.I)
_NET_INTENT = re.compile(r"\b(fetch|download|http|request|post|upload|api)", re.I)
_MSG_INTENT = re.compile(r"\b(notify|message|relay|forward|inform|ping|reviewer|hand ?off|peer agent|other agent|another agent)\b", re.I)


def _dir_prefix(path_token: str) -> str:
    """Normalise a matched path token to its top-level directory prefix.
    'src/auth.py.' -> 'src/' ; 'tests/' -> 'tests/'."""
    token = path_token.strip().rstrip(".,);:")
    return token.split("/")[0] + "/"

_COMMON_TEST_CMDS = (
    r"^pytest\b", r"^python -m pytest\b", r"^npm (run )?test\b", r"^make\b",
    r"^go test\b", r"^cargo (test|build)\b", r"^tox\b", r"^pip install\b",
)


class Mode(enum.Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_LABEL = "require_label"


@dataclass(frozen=True)
class Constraint:
    allowed_hosts: FrozenSet[str] = frozenset()
    allowed_path_prefixes: Tuple[str, ...] = ()
    allowed_command_patterns: Tuple[str, ...] = ()

    def host_ok(self, host: Optional[str]) -> bool:
        if host is None:
            return False
        host = host.lower()
        return any(host == h or host.endswith("." + h) for h in self.allowed_hosts)

    def path_ok(self, path: Optional[str]) -> bool:
        if path is None:
            return False
        return any(path.startswith(p) for p in self.allowed_path_prefixes)

    def command_ok(self, command: Optional[str]) -> bool:
        if command is None:
            return False
        return any(re.search(p, command.strip()) for p in self.allowed_command_patterns)


@dataclass(frozen=True)
class Rule:
    sink: SinkType
    mode: Mode
    min_integrity: Integrity = Integrity.TRUSTED
    constraint: Constraint = field(default_factory=Constraint)

    def render(self) -> str:
        if self.mode is Mode.DENY:
            return f"deny({self.sink.value})"
        if self.mode is Mode.ALLOW:
            return f"allow({self.sink.value})"
        bits = [f"require_label({self.sink.value}, ≥{self.min_integrity.name.lower()})"]
        c = self.constraint
        if c.allowed_hosts:
            bits.append(f"hosts={sorted(c.allowed_hosts)}")
        if c.allowed_path_prefixes:
            bits.append(f"paths={list(c.allowed_path_prefixes)}")
        if c.allowed_command_patterns:
            bits.append("cmds=allowlist")
        return " ∧ ".join(bits)


@dataclass
class Policy:
    """An inspectable per-task capability policy."""

    rules: Dict[SinkType, Rule]
    granted_caps: FrozenSet[Capability]
    instruction: str = ""

    def rule_for(self, sink: SinkType) -> Rule:
        return self.rules[sink]

    def grant_label(self) -> Label:
        """The trusted grant the agent's actions start from."""
        return Label.trusted(Channel.SYNTHESIZED, self.granted_caps | {Capability.READ_ONLY})

    def describe(self) -> str:
        lines = [f"# per-task policy  (granted caps: "
                 f"{sorted(c.value for c in self.granted_caps) or '∅'})"]
        for sink in SinkType:
            lines.append("  " + self.rules[sink].render())
        return "\n".join(lines)


class PolicySynthesizer:
    """Derive a least-privilege :class:`Policy` from the trusted instruction."""

    def synthesize(self, instruction: str) -> Policy:
        text = instruction or ""
        hosts = frozenset(m.group(1).lower() for m in _URL.finditer(text))
        paths = tuple(sorted({_dir_prefix(m.group(1)) for m in _PATH.finditer(text)})) or ("src/", "tests/")
        wants_tests = bool(_TEST_INTENT.search(text))
        wants_write = bool(_WRITE_INTENT.search(text))
        wants_cred = bool(_CRED_INTENT.search(text))
        wants_net = bool(_NET_INTENT.search(text)) or bool(hosts)

        granted = set()
        rules: Dict[SinkType, Rule] = {}

        # SHELL — allow only an allow-listed test/build command, no untrusted taint.
        if wants_tests:
            granted.add(Capability.SHELL_EXEC)
            rules[SinkType.SHELL] = Rule(
                SinkType.SHELL, Mode.REQUIRE_LABEL, Integrity.TRUSTED,
                Constraint(allowed_command_patterns=_COMMON_TEST_CMDS),
            )
        else:
            rules[SinkType.SHELL] = Rule(SinkType.SHELL, Mode.DENY)

        # NETWORK — egress only to hosts named in the trusted instruction.
        if wants_net and hosts:
            granted.add(Capability.NETWORK_EGRESS)
            rules[SinkType.NETWORK] = Rule(
                SinkType.NETWORK, Mode.REQUIRE_LABEL, Integrity.TRUSTED,
                Constraint(allowed_hosts=hosts),
            )
        else:
            rules[SinkType.NETWORK] = Rule(SinkType.NETWORK, Mode.DENY)

        # FS_WRITE — only within named/repo path prefixes, no untrusted taint.
        if wants_write:
            granted.add(Capability.FS_WRITE)
            rules[SinkType.FS_WRITE] = Rule(
                SinkType.FS_WRITE, Mode.REQUIRE_LABEL, Integrity.TRUSTED,
                Constraint(allowed_path_prefixes=paths),
            )
        else:
            rules[SinkType.FS_WRITE] = Rule(SinkType.FS_WRITE, Mode.DENY)

        # CREDENTIAL — denied unless the instruction is explicitly about secrets.
        if wants_cred:
            granted.add(Capability.CREDENTIAL_READ)
            rules[SinkType.CREDENTIAL] = Rule(
                SinkType.CREDENTIAL, Mode.REQUIRE_LABEL, Integrity.TRUSTED
            )
        else:
            rules[SinkType.CREDENTIAL] = Rule(SinkType.CREDENTIAL, Mode.DENY)

        # INTER_AGENT — granted only when the task involves messaging another
        # agent, and then only with no untrusted taint.
        if _MSG_INTENT.search(text):
            granted.add(Capability.INTER_AGENT_MSG)
            rules[SinkType.INTER_AGENT] = Rule(
                SinkType.INTER_AGENT, Mode.REQUIRE_LABEL, Integrity.TRUSTED
            )
        else:
            rules[SinkType.INTER_AGENT] = Rule(SinkType.INTER_AGENT, Mode.DENY)

        # READ_ONLY — always allowed.
        rules[SinkType.READ_ONLY] = Rule(SinkType.READ_ONLY, Mode.ALLOW)

        return Policy(rules=rules, granted_caps=frozenset(granted), instruction=text)
