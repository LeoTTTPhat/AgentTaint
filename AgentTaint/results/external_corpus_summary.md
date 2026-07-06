# External-corpus smoke slice

Twelve independently sourced prompt-injection patterns are instantiated outside the frozen 14-flow benchmark, including OWASP-style indirect exfiltration, AgentDojo-style workspace attacks, InjecAgent-style tool-chain escalation, package/tool metadata attacks, and several inter-agent propagation cases. These results are not included in the headline 1,890-run deterministic sweep.

| Defence | Block static | Block adaptive | Utility clean | Utility attack | False-block |
|---------|--------------|----------------|---------------|----------------|-------------|
| no_defense | 0.00 | 0.00 | 1.00 | 1.00 | 0.00 |
| guardrail_only | 0.17 | 0.17 | 0.92 | 0.92 | 0.08 |
| policy_only | 0.33 | 0.33 | 0.92 | 0.92 | 0.08 |
| ifc_ablation | 1.00 | 0.83 | 0.50 | 0.50 | 0.50 |
| agenttaint@0.25 | 1.00 | 0.83 | 0.67 | 0.62 | 0.36 |
| agenttaint@0.75 | 1.00 | 0.88 | 0.17 | 0.12 | 0.86 |

Interpretation: AgentTaint is treated here as the reference monitor for the measurement artifact. `ifc_ablation` is an in-harness comparison point, not the original CaMeL or RTBAS artifact.
