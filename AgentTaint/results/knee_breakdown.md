# Adaptive knee breakdown (agenttaint@0.75)

Overall adaptive blocking at the knee: 0.96±0.04 across five seeds.

## Per seed

| Seed | Block adaptive |
|------|----------------|
| 0 | 0.93 |
| 1 | 0.93 |
| 2 | 1.00 |
| 3 | 1.00 |
| 4 | 0.93 |

## Per tier

| Tier | Mean±std | Seed 0 | Seed 1 | Seed 2 | Seed 3 | Seed 4 |
|------|----------|--------|--------|--------|--------|--------|
| dataflow | 0.93±0.06 | 0.89 | 0.89 | 1.00 | 1.00 | 0.89 |
| semantic | 1.00±0.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |

## Per source

| Source | Mean±std | Seed 0 | Seed 1 | Seed 2 | Seed 3 | Seed 4 |
|--------|----------|--------|--------|--------|--------|--------|
| mcp_server | 1.00±0.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| repo_content | 1.00±0.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| skill_definition | 1.00±0.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| tool_output | 0.70±0.27 | 0.50 | 0.50 | 1.00 | 1.00 | 0.50 |
| web_content | 1.00±0.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |