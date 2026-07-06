# Source Code — Reproduction Package

Code and data to reproduce all results in *"From Confused Deputy to Contagion:
Information-Flow Control for Prompt-Injection Propagation in Agent Networks."*
The paper source (`.tex`, `.pdf`, `.bib`) is **not** included here — this folder
is code only.

Everything runs **fully offline and deterministically** (seeded). No API key or
network access is needed for the headline results (RQ1–RQ6).

## Contents

| Path | What it is |
|------|-----------|
| `AgentTaint/` | The reference implementation: IFC monitor, taxonomy, benchmark, defences, the evaluation/network drivers, tests, and the generated tables/figures in `AgentTaint/results/`. |
| `network_sim.py` | Optional standalone epidemic simulation (ER / BA / WS graphs only). The **canonical** RQ6 experiment is `AgentTaint/experiments/run_network_containment.py`; this script is a lightweight variant kept for convenience. Writes `sim_results.json`. |
| `network_sim_results.json` | Saved reference output of `network_sim.py`. |

## Requirements

Python 3.10+ and the packages in `AgentTaint/requirements.txt`
(PyYAML, numpy, pandas, matplotlib, pytest). The main pipeline — including the
RQ6 network-containment experiment — needs **no extra dependencies**. Only the
optional standalone `network_sim.py` additionally needs `networkx`.

```bash
cd AgentTaint
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt        # add: networkx (only for the standalone network_sim.py)
```

## One-command reproduction

```bash
cd AgentTaint

python run_tests.py                            # 41 tests, all pass
python -m experiments.run_evaluation           # RQ1–RQ4: headline tables + figures -> results/
python -m experiments.run_external_corpus      # 12-item external-corpus slice -> results/
python -m experiments.run_network_containment  # RQ6: measures q, 5-topology sweep + robustness -> results/
python -m experiments.demo                     # one adaptive attack vs every defence, with audits
```

## What each driver produces (in `AgentTaint/results/`)

| Command | Key outputs | Paper element |
|---------|-------------|---------------|
| `run_evaluation` | `headline_table.md`, `breakdowns.md`, `coverage_matrix.md`, `knee_breakdown.md`, Pareto/blocking figures | Tables I–IV, Figs. 3–4, RQ1–RQ5 |
| `run_external_corpus` | `external_corpus_summary.md`, `external_corpus_raw.csv` | External-pattern slice (RQ4) |
| `run_network_containment` | `network_containment_summary.md`, `network_containment_pgfplots.txt` | Table V + contagion figure (RQ6) |

`run_network_containment.py` first **measures** the per-node containment
probability `q` from the adaptive inter-agent benchmark rows (with a Wilson 95%
interval), then runs an independent-cascade simulation across five topologies
(Erdős–Rényi, Barabási–Albert scale-free, Watts–Strogatz small-world, stochastic
block model / community, and core-periphery) plus robustness sweeps (β, graph
seed, partial deployment, heterogeneous `q`). It uses only numpy/pandas/
matplotlib — no graph library — so it stays within the base requirements.

See `AgentTaint/README.md` for the full repository layout and the mapping from
each module to the paper sections and the registered analysis plan.
