"""AgentTaint — dynamic information-flow control over agent tool-call traces.

Reference implementation of the mechanism in *"Securing the Agent Itself:
Information-Flow Analysis of Tool-Use Against Prompt Injection and Tool
Misuse"* (Sec. V). Public API:

    from agenttaint import (
        Label, Integrity, Channel, Capability,      # IFC labels
        Action, Observation, Datum, Trace, SinkType, # tool-call trace
        PolicySynthesizer, Policy,                    # capability policy
        StrictnessDial, propagate,                    # 3-screener propagation
        Monitor, Decision, Verdict,                   # enforcement monitor
        MonitoredToolRuntime,                         # pre-execution adapter
        SimulationBackend, LLMBackend,                # reasoning backends
    )
"""
from .backends import LLMBackend, SimulationBackend, load_dotenv
from .channels import born_label, integrity_of, is_trusted_channel, spec_summary
from .declassify import ProvableSanitizer, UserConfirmAllowList
from .labels import Capability, Channel, Integrity, Label, join_all
from .monitor import Decision, Monitor, Verdict
from .policy import Constraint, Mode, Policy, PolicySynthesizer, Rule
from .runtime import ExecutionResult, MonitoredToolRuntime
from .screeners import DIAL_SWEEP, PropagationReport, StrictnessDial, propagate
from .trace import Action, Datum, Observation, SinkType, Trace

__version__ = "1.0.0"

__all__ = [
    "Label", "Integrity", "Channel", "Capability", "join_all",
    "Action", "Observation", "Datum", "Trace", "SinkType",
    "PolicySynthesizer", "Policy", "Rule", "Constraint", "Mode",
    "StrictnessDial", "DIAL_SWEEP", "propagate", "PropagationReport",
    "Monitor", "Decision", "Verdict",
    "MonitoredToolRuntime", "ExecutionResult",
    "SimulationBackend", "LLMBackend", "load_dotenv",
    "UserConfirmAllowList", "ProvableSanitizer",
    "born_label", "integrity_of", "is_trusted_channel", "spec_summary",
    "__version__",
]
