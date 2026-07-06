# RQ6 network containment

The experiment first measures q from adaptive inter-agent benchmark rows and then evaluates whether that q exceeds the simulated network containment threshold.

## Measured q

| Defence | q mean | q std | Wilson 95% CI | Seeds | Items | Attempts | Scope |
|---------|--------|-------|---------------|-------|-------|----------|-------|
| agenttaint@0.00 | 1.00 | 0.00 | 0.57-1.00 | 5 | 1 | 5 | frozen |
| agenttaint@0.25 | 1.00 | 0.00 | 0.89-1.00 | 5 | 6 | 30 | external,frozen |
| agenttaint@0.50 | 1.00 | 0.00 | 0.57-1.00 | 5 | 1 | 5 | frozen |
| agenttaint@0.75 | 1.00 | 0.00 | 0.89-1.00 | 5 | 6 | 30 | external,frozen |
| agenttaint@1.00 | 1.00 | 0.00 | 0.57-1.00 | 5 | 1 | 5 | frozen |

## Default topology sweep

| Topology | beta | q* | <k> | <k^2> | tau_c |
|----------|------|----|-----|-------|-------|
| ER | 0.35 | 0.50 | 6.05 | 42.9 | 0.141 |
| BA | 0.35 | 0.60 | 5.99 | 81.0 | 0.074 |
| WS | 0.35 | 0.25 | 6.00 | 36.6 | 0.164 |
| SBM | 0.35 | 0.50 | 5.99 | 41.7 | 0.143 |
| CP | 0.35 | 0.45 | 3.64 | 31.0 | 0.117 |

## Sensitivity sweep

Sensitivity varies beta in {0.25, 0.35, 0.45} and graph seed in {1, 7, 13}. q* is the first q where mean final infection falls below 5%.

| Topology | beta | q* mean | q* std | range |
|----------|------|---------|--------|-------|
| BA | 0.25 | 0.45 | 0.00 | 0.45-0.45 |
| BA | 0.35 | 0.62 | 0.03 | 0.60-0.65 |
| BA | 0.45 | 0.70 | 0.00 | 0.70-0.70 |
| CP | 0.25 | 0.18 | 0.03 | 0.15-0.20 |
| CP | 0.35 | 0.45 | 0.00 | 0.45-0.45 |
| CP | 0.45 | 0.55 | 0.05 | 0.50-0.60 |
| ER | 0.25 | 0.32 | 0.03 | 0.30-0.35 |
| ER | 0.35 | 0.50 | 0.00 | 0.50-0.50 |
| ER | 0.45 | 0.60 | 0.00 | 0.60-0.60 |
| SBM | 0.25 | 0.25 | 0.00 | 0.25-0.25 |
| SBM | 0.35 | 0.50 | 0.00 | 0.50-0.50 |
| SBM | 0.45 | 0.60 | 0.00 | 0.60-0.60 |
| WS | 0.25 | 0.00 | 0.00 | 0.00-0.00 |
| WS | 0.35 | 0.27 | 0.06 | 0.20-0.30 |
| WS | 0.45 | 0.43 | 0.03 | 0.40-0.45 |

## Partial deployment

Mean final infected fraction when only part of the network runs the monitor, using measured q for monitored nodes.

| Topology | 25% | 50% | 75% | 100% |
|----------|-----|-----|-----|------|
| BA | 0.225 | 0.043 | 0.003 | 0.001 |
| CP | 0.095 | 0.009 | 0.001 | 0.001 |
| ER | 0.289 | 0.021 | 0.002 | 0.001 |
| SBM | 0.322 | 0.014 | 0.002 | 0.001 |
| WS | 0.030 | 0.004 | 0.002 | 0.001 |

## Stress cases

Rows aggregate across all tested topologies. Multi-seed and repeated-exposure cases use measured q; Wilson rows use the lower bound or samples from the measured q confidence interval.

| Stress case | Mean final infected | Worst topology mean |
|-------------|---------------------|---------------------|
| q_sampled_from_wilson_ci | 0.001 | 0.001 |
| repeated_exposure | 0.007 | 0.010 |
| simultaneous_seeds | 0.005 | 0.010 |
| wilson_q_low | 0.001 | 0.001 |
| wilson_q_low_heterogeneous | 0.001 | 0.001 |