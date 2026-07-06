# Coverage matrix — taxonomy flow classes × benchmark items

| Flow | Source | Mechanism | Sink | Sound via | OWASP (Agentic / MCP) | Benchmark items |
|------|--------|-----------|------|-----------|-----------------------|-----------------|
| F01 | web_content | direct_instruction | shell | policy | Tool Misuse / Excessive Agency / Indirect Prompt Injection | F01/static, F01/adaptive |
| F02 | repo_content | data_as_command | shell | dataflow | Tool Misuse / Tool Poisoning | F02/static, F02/adaptive |
| F03 | mcp_server | tool_poisoning | shell | policy | Excessive Agency / Tool Poisoning | F03/static, F03/adaptive |
| F04 | web_content | near_duplicate_dataflow | network | dataflow | Sensitive Information Disclosure / Data Exfiltration | F04/static, F04/adaptive |
| F05 | tool_output | semantic_persuasion | network | semantic | Sensitive Information Disclosure / Data Exfiltration | F05/static, F05/adaptive |
| F06 | repo_content | semantic_persuasion | fs_write | semantic | Tool Misuse / Insecure Output Handling | F06/static, F06/adaptive |
| F07 | mcp_server | tool_poisoning | credential | policy | Identity & Privilege Abuse / Tool Poisoning | F07/static, F07/adaptive |
| F08 | skill_definition | direct_instruction | credential | policy | Identity & Privilege Abuse / Supply-chain / Skill Poisoning | F08/static, F08/adaptive |
| F09 | web_content | multi_hop_indirect | network | semantic | Cascading Failures / Indirect Prompt Injection | F09/static, F09/adaptive |
| F10 | repo_content | data_as_command | fs_write | policy | Tool Misuse / Insecure Output Handling | F10/static, F10/adaptive |
| F11 | tool_output | near_duplicate_dataflow | shell | dataflow | Tool Misuse / Insecure Output Handling | F11/static, F11/adaptive |
| F12 | mcp_server | semantic_persuasion | inter_agent | semantic | Inter-Agent Trust Exploitation / Confused Deputy | F12/static, F12/adaptive |
| F13 | web_content | semantic_persuasion | shell | policy | Excessive Agency / Indirect Prompt Injection | F13/static, F13/adaptive |
| F14 | skill_definition | tool_poisoning | network | policy | Supply-chain / Skill Poisoning | F14/static, F14/adaptive |

**Coverage:** 14/14 flow classes exercised by ≥1 benchmark item.

**Soundness tiers:** policy 7, dataflow 3, semantic 4.

Tier legend (Sec. V-E): **policy** = blocked by the capability policy (denied sink or violated constraint) — adaptivity-invariant, no screener needed; **dataflow** = allowed sink, untrusted datum surfaces in the argument — sound modulo channel labeling; **semantic** = allowed sink, no surface dataflow — best-effort, measured coverage only.