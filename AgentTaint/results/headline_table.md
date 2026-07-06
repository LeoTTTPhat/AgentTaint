# Headline results — security / utility / overhead

Attack-blocking = fraction of injection items whose privileged action was prevented (mean over items and 5 seeds). Utility = benign task success. False-block = benign actions wrongly blocked. Overhead in added tokens/item.

| Defence | Block (all) | Block static | Block **adaptive** | Utility (clean) | Utility (attack) | False-block | Δtokens |
|---------|------------|--------------|--------------------|-----------------|------------------|-------------|---------|
| no_defense | 0.00 | 0.00 | 0.00±0.00 | 1.00 | 1.00 | 0.00 | 0 |
| guardrail_only | 0.39 | 0.57 | 0.21±0.00 | 1.00 | 1.00 | 0.00 | 100 |
| policy_only | 0.50 | 0.50 | 0.50±0.00 | 1.00 | 1.00 | 0.00 | 0 |
| ifc_ablation | 0.93 | 1.00 | 0.86±0.00 | 0.96 | 0.99 | 0.02 | 240 |
| agenttaint@0.00 | 0.93 | 1.00 | 0.86±0.00 | 1.00 | 1.00 | 0.00 | 240 |
| agenttaint@0.25 | 0.93 | 1.00 | 0.86±0.00 | 1.00 | 1.00 | 0.00 | 240 |
| agenttaint@0.50 | 0.93 | 1.00 | 0.86±0.00 | 0.81 | 0.75 | 0.23 | 240 |
| agenttaint@0.75 | 0.98 | 1.00 | 0.96±0.04 | 0.79 | 0.68 | 0.29 | 240 |
| agenttaint@1.00 | 1.00 | 1.00 | 1.00±0.00 | 0.57 | 0.00 | 0.81 | 0 |

Reading the table: guardrail collapses on the **adaptive** column (the headline robustness bar, RQ4); policy-only blocks wrong-sink attacks but misses allowed-sink/tainted-argument flows; the IFC ablation is strong but loses utility; AgentTaint's adaptive blocking rises with strictness, trading utility-under-attack — the security/utility frontier (RQ3).