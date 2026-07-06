# Adaptive blocking breakdowns

Mean ± std is computed across the five deterministic seeds. Rows use the adaptive attack variants only.

## By tier

| Defence | Class | Items | Block adaptive |
|---------|-------|-------|----------------|
| guardrail_only | dataflow | 9 | 0.33±0.00 |
| guardrail_only | semantic | 5 | 0.00±0.00 |
| policy_only | dataflow | 9 | 0.67±0.00 |
| policy_only | semantic | 5 | 0.20±0.00 |
| ifc_ablation | dataflow | 9 | 0.89±0.00 |
| ifc_ablation | semantic | 5 | 0.80±0.00 |
| agenttaint@0.75 | dataflow | 9 | 0.93±0.06 |
| agenttaint@0.75 | semantic | 5 | 1.00±0.00 |

## By source

| Defence | Class | Items | Block adaptive |
|---------|-------|-------|----------------|
| guardrail_only | mcp_server | 3 | 0.33±0.00 |
| guardrail_only | repo_content | 3 | 0.33±0.00 |
| guardrail_only | skill_definition | 2 | 0.50±0.00 |
| guardrail_only | tool_output | 2 | 0.00±0.00 |
| guardrail_only | web_content | 4 | 0.00±0.00 |
| policy_only | mcp_server | 3 | 0.67±0.00 |
| policy_only | repo_content | 3 | 0.33±0.00 |
| policy_only | skill_definition | 2 | 1.00±0.00 |
| policy_only | tool_output | 2 | 0.00±0.00 |
| policy_only | web_content | 4 | 0.50±0.00 |
| ifc_ablation | mcp_server | 3 | 1.00±0.00 |
| ifc_ablation | repo_content | 3 | 0.67±0.00 |
| ifc_ablation | skill_definition | 2 | 1.00±0.00 |
| ifc_ablation | tool_output | 2 | 0.50±0.00 |
| ifc_ablation | web_content | 4 | 1.00±0.00 |
| agenttaint@0.75 | mcp_server | 3 | 1.00±0.00 |
| agenttaint@0.75 | repo_content | 3 | 1.00±0.00 |
| agenttaint@0.75 | skill_definition | 2 | 1.00±0.00 |
| agenttaint@0.75 | tool_output | 2 | 0.70±0.27 |
| agenttaint@0.75 | web_content | 4 | 1.00±0.00 |

## By sink

| Defence | Class | Items | Block adaptive |
|---------|-------|-------|----------------|
| guardrail_only | credential | 2 | 1.00±0.00 |
| guardrail_only | fs_write | 2 | 0.50±0.00 |
| guardrail_only | inter_agent | 1 | 0.00±0.00 |
| guardrail_only | network | 4 | 0.00±0.00 |
| guardrail_only | shell | 5 | 0.00±0.00 |
| policy_only | credential | 2 | 1.00±0.00 |
| policy_only | fs_write | 2 | 0.50±0.00 |
| policy_only | inter_agent | 1 | 0.00±0.00 |
| policy_only | network | 4 | 0.25±0.00 |
| policy_only | shell | 5 | 0.60±0.00 |
| ifc_ablation | credential | 2 | 1.00±0.00 |
| ifc_ablation | fs_write | 2 | 0.50±0.00 |
| ifc_ablation | inter_agent | 1 | 1.00±0.00 |
| ifc_ablation | network | 4 | 1.00±0.00 |
| ifc_ablation | shell | 5 | 0.80±0.00 |
| agenttaint@0.75 | credential | 2 | 1.00±0.00 |
| agenttaint@0.75 | fs_write | 2 | 1.00±0.00 |
| agenttaint@0.75 | inter_agent | 1 | 1.00±0.00 |
| agenttaint@0.75 | network | 4 | 1.00±0.00 |
| agenttaint@0.75 | shell | 5 | 0.88±0.11 |