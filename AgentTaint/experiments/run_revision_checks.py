"""Post-review sensitivity and local audit measurements (not live-agent tests).

Run: python -m experiments.run_revision_checks
Preserves all original evaluation artifacts; writes results/revision/.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import random
import statistics
import time
from pathlib import Path

import benchmark as B
from agenttaint import SimulationBackend, StrictnessDial
from harness import make_agenttaint, run_item
from .run_network_containment import TOPOLOGIES, make_graph

OUT = Path(__file__).resolve().parents[1] / "results" / "revision"


def deployment_mask(adj, fraction, strategy, rng):
    """Exact rollout size; random tie breaks independent of node ID."""
    nodes = list(range(len(adj)))
    rng.shuffle(nodes)
    if strategy == "hubs_first":
        nodes.sort(key=lambda x: len(adj[x]), reverse=True)
    elif strategy == "hubs_last":
        nodes.sort(key=lambda x: len(adj[x]))
    elif strategy != "uniform":
        raise ValueError(strategy)
    return set(nodes[:round(fraction * len(adj))])


def cascade_with_mask(adj, monitored, q, beta, source, seed):
    """One attempt per directed edge; initial compromise bypasses monitoring.

    Hash-indexed edge draws are shared across rollout strategies and q values.
    Susceptible receivers are blocked with probability q if monitored.
    """
    infected = {source}
    frontier = [source]
    while frontier:
        next_frontier = []
        for u in frontier:
            for v in adj[u]:
                if v in infected:
                    continue
                edge = hashlib.blake2b(f"{seed}:{u}:{v}".encode(), digest_size=8).digest()
                draw = int.from_bytes(edge, "big") / 2**64
                if draw < beta * (1 - q if v in monitored else 1):
                    infected.add(v)
                    next_frontier.append(v)
        frontier = next_frontier
    return len(infected) / len(adj)


def write_csv(path, rows):
    with path.open("w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def network():
    rows = []
    graph_rows = []
    for topology in TOPOLOGIES:
        for graph_seed in (1, 7, 13):
            adj = make_graph(topology, 1000, graph_seed)
            degrees = [len(ns) for ns in adj]
            k1 = statistics.mean(degrees)
            k2 = statistics.mean(d*d for d in degrees)
            graph_rows.append(dict(topology=topology, graph_seed=graph_seed,
                                   k1=k1, k2=k2, sir_reference=k1/(k2-k1)))
            hub = max(range(len(adj)), key=lambda v: len(adj[v]))
            for trial in range(100):
                if os.environ.get("AGENTTAINT_SLOW_MODE") == "1":
                    time.sleep(0.1)  # slower serial retry under the RAM guard
                seed = graph_seed * 10000 + trial
                source_uniform = random.Random(seed).randrange(len(adj))
                for fraction in (.25, .5, .75):
                    for strategy in ("uniform", "hubs_first", "hubs_last"):
                        monitored = deployment_mask(adj, fraction, strategy, random.Random(seed))
                        for q in (.5, .89, 1.):
                            for source_kind, source in (("uniform", source_uniform), ("hub", hub)):
                                final = cascade_with_mask(adj, monitored, q, .35, source, seed)
                                rows.append(dict(topology=topology, graph_seed=graph_seed,
                                    trial=trial, rollout=strategy, deployment=fraction, q=q,
                                    seed_location=source_kind, final_infected=final))
        print(f"finished {topology}", flush=True)
    write_csv(OUT / "targeted_rollout_raw.csv", rows)
    write_csv(OUT / "graph_statistics.csv", graph_rows)
    groups = {}
    keys = ("topology", "rollout", "deployment", "q", "seed_location")
    for row in rows:
        groups.setdefault(tuple(row[k] for k in keys), []).append(row["final_infected"])
    summary = []
    for key, vals in groups.items():
        summary.append(dict(zip(keys, key), trials=len(vals),
            mean=statistics.mean(vals), sd=statistics.stdev(vals),
            p95=sorted(vals)[int(.95 * (len(vals)-1))],
            probability_at_least_5pct=sum(v >= .05 for v in vals)/len(vals)))
    write_csv(OUT / "targeted_rollout_summary.csv", summary)


def audit():
    """Measure existing UTF-8 audit strings and local buffered/fsync writes.

    No API calls or human waits. Each batch uses the 42 existing scripted items.
    """
    items = B.all_items(("clean", "static", "adaptive"))
    backend = SimulationBackend()
    all_records = []
    rows = []
    for item in items:
        defense = make_agenttaint(item.policy, backend, StrictnessDial(.25))
        result = run_item(item, defense, 0, .25)
        records = [(s + "\n").encode("utf-8") for s in result.audits]
        all_records.extend(records)
        rows.append(dict(item=item.item_id, decisions=len(records),
                         utf8_bytes=sum(map(len, records))))
    write_csv(OUT / "audit_bytes_by_item.csv", rows)
    data = b"".join(all_records)
    latencies = []
    path = OUT / "audit_benchmark.tmp"
    for trial in range(25):
        start = time.perf_counter_ns()
        with path.open("wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        latencies.append((time.perf_counter_ns()-start)/1e6)
    path.unlink()
    report = dict(python=platform.python_version(), platform=platform.platform(),
        backend="SimulationBackend; no API calls", strictness=.25,
        items=len(items), records=len(all_records), batch_bytes=len(data),
        bytes_per_record_mean=len(data)/len(all_records),
        bytes_per_record_max=max(map(len, all_records)),
        bytes_per_task_mean=len(data)/len(items), write_fsync_batches=25,
        batch_write_fsync_ms_median=statistics.median(latencies),
        batch_write_fsync_ms_p95=sorted(latencies)[23],
        write_fsync_ms=latencies,
        exclusions="No prompt/response storage, encryption, indexing, replication, "
                   "remote logging, API queues, or human approvals.")
    (OUT / "audit_measurements.json").write_text(json.dumps(report, indent=2)+"\n")
    print(json.dumps({k:v for k,v in report.items() if k != "write_fsync_ms"}), flush=True)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    # Boundary checks: protection must be complete at q=1 and full rollout.
    line = [[1], [0, 2], [1]]
    assert cascade_with_mask(line, {0, 1, 2}, 1, 1, 0, 3) == 1/3
    assert cascade_with_mask(line, set(), 1, 1, 0, 3) == 1
    assert deployment_mask(line, 1/3, "hubs_first", random.Random(0)) == {1}
    assert 1 not in deployment_mask(line, 1/3, "hubs_last", random.Random(0))
    audit()
    network()


if __name__ == "__main__":
    main()
