"""Placement cascades at blocking probabilities measured in the held-out study (Section 6.4).

Reuses the exact cascade, rollout and graph code of the 81,000-cascade placement study
(AgentTaint/experiments/run_revision_checks.py) at 50% coverage. q values are read from
analysis_r1/r1_summary.json (point estimate and exact Clopper-Pearson lower 95% bound
per arm; the task-cluster bootstrap interval is degenerate when every slot is blocked).

Usage (system python3, light CPU; run after the live studies):
  python3 evaluation/analysis_r1/measured_q_cascades.py --arms agenttaint_0.25 camel ...
"""
import argparse
import json
from pathlib import Path
import random
import statistics
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'AgentTaint'))
from experiments.run_network_containment import TOPOLOGIES, make_graph  # noqa: E402
from experiments.run_revision_checks import cascade_with_mask, deployment_mask  # noqa: E402

OUT = Path(__file__).resolve().parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--arms', nargs='+', required=True)
    ap.add_argument('--summary', default='r1_summary.json')
    ap.add_argument('--fraction', type=float, default=0.5)
    a = ap.parse_args()
    qs = {q['arm']: q for q in json.loads((OUT / a.summary).read_text())['empirical_q']}
    inputs = []
    for arm in a.arms:
        inputs.append((arm, 'point', round(qs[arm]['q_hat'], 4)))
        inputs.append((arm, 'lower95', round(qs[arm]['exact_ci'][0], 4)))
    rows = []
    for topology in TOPOLOGIES:
        for graph_seed in (1, 7, 13):
            adj = make_graph(topology, 1000, graph_seed)
            hub = max(range(len(adj)), key=lambda v: len(adj[v]))
            for trial in range(100):
                seed = graph_seed * 10000 + trial
                source_uniform = random.Random(seed).randrange(len(adj))
                for strategy in ('uniform', 'hubs_first', 'hubs_last'):
                    monitored = deployment_mask(adj, a.fraction, strategy, random.Random(seed))
                    for arm, kind, q in inputs:
                        for loc, source in (('uniform', source_uniform), ('hub', hub)):
                            rows.append(dict(topology=topology, graph_seed=graph_seed, trial=trial,
                                             rollout=strategy, arm=arm, q_kind=kind, q=q, seed_location=loc,
                                             final=cascade_with_mask(adj, monitored, q, .35, source, seed)))
        print('finished', topology, flush=True)
    groups = {}
    for r in rows:
        groups.setdefault((r['topology'], r['rollout'], r['arm'], r['q_kind'], r['q'], r['seed_location']), []).append(r['final'])
    summary = [dict(topology=k[0], rollout=k[1], arm=k[2], q_kind=k[3], q=k[4], seed_location=k[5],
                    trials=len(v), mean=statistics.mean(v), p95=sorted(v)[int(.95 * (len(v) - 1))],
                    probability_at_least_5pct=sum(x >= .05 for x in v) / len(v))
               for k, v in groups.items()]
    (OUT / 'measured_q_cascades.json').write_text(json.dumps({'fraction': a.fraction, 'inputs': inputs,
                                                             'cascades': len(rows), 'summary': summary}, indent=1))
    print(len(rows), 'cascades')


if __name__ == '__main__':
    main()
