"""RQ6 network-containment experiment.

This script measures the per-node containment probability q from the
inter-agent benchmark item, then uses that measured q in an independent-cascade
network simulation. It intentionally avoids extra graph dependencies so the
artifact stays within the existing requirements.

    python -m experiments.run_network_containment
"""
from __future__ import annotations

import os
import random
from dataclasses import dataclass
from math import sqrt
from typing import Iterable

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "results")
RAW_RESULTS = os.path.join(RESULTS, "raw_results.csv")
EXTERNAL_RESULTS = os.path.join(RESULTS, "external_corpus_raw.csv")

N_DEFAULT = 1000
MEAN_DEGREE = 6
BETA_DEFAULT = 0.35
TRIALS_DEFAULT = 150
QS = [round(float(x), 2) for x in np.arange(0, 1.0001, 0.05)]
TOPOLOGIES = ("ER", "BA", "WS", "SBM", "CP")
FIGURE_TOPOLOGIES = ("ER", "BA", "WS")
WILSON_Z = 1.96


@dataclass(frozen=True)
class GraphStats:
    topology: str
    graph_seed: int
    k1: float
    k2: float
    tau_c: float


def _empty_adj(n: int) -> list[set[int]]:
    return [set() for _ in range(n)]


def _add_edge(adj: list[set[int]], u: int, v: int) -> None:
    if u == v:
        return
    adj[u].add(v)
    adj[v].add(u)


def er_graph(n: int, mean_degree: int, seed: int) -> list[list[int]]:
    rng = random.Random(seed)
    p = mean_degree / (n - 1)
    adj = _empty_adj(n)
    for u in range(n):
        for v in range(u + 1, n):
            if rng.random() < p:
                _add_edge(adj, u, v)
    return [sorted(xs) for xs in adj]


def ba_graph(n: int, m: int, seed: int) -> list[list[int]]:
    rng = random.Random(seed)
    adj = _empty_adj(n)
    repeated: list[int] = []

    for u in range(m + 1):
        for v in range(u + 1, m + 1):
            _add_edge(adj, u, v)

    for node, neigh in enumerate(adj[:m + 1]):
        repeated.extend([node] * len(neigh))

    for new_node in range(m + 1, n):
        targets: set[int] = set()
        while len(targets) < m:
            targets.add(rng.choice(repeated))
        for target in targets:
            _add_edge(adj, new_node, target)
        repeated.extend(targets)
        repeated.extend([new_node] * len(targets))

    return [sorted(xs) for xs in adj]


def ws_graph(n: int, mean_degree: int, rewire_p: float, seed: int) -> list[list[int]]:
    rng = random.Random(seed)
    k = mean_degree
    adj = _empty_adj(n)

    for u in range(n):
        for j in range(1, k // 2 + 1):
            _add_edge(adj, u, (u + j) % n)

    for u in range(n):
        for j in range(1, k // 2 + 1):
            v = (u + j) % n
            if v not in adj[u] or rng.random() >= rewire_p:
                continue
            adj[u].remove(v)
            adj[v].remove(u)
            candidates = [x for x in range(n) if x != u and x not in adj[u]]
            w = rng.choice(candidates)
            _add_edge(adj, u, w)

    return [sorted(xs) for xs in adj]


def sbm_graph(n: int, groups: int, seed: int) -> list[list[int]]:
    rng = random.Random(seed)
    adj = _empty_adj(n)
    block = n // groups
    p_in = 0.025
    p_out = 0.00125
    for u in range(n):
        bu = min(u // block, groups - 1)
        for v in range(u + 1, n):
            bv = min(v // block, groups - 1)
            if rng.random() < (p_in if bu == bv else p_out):
                _add_edge(adj, u, v)
    return [sorted(xs) for xs in adj]


def core_periphery_graph(n: int, seed: int) -> list[list[int]]:
    rng = random.Random(seed)
    adj = _empty_adj(n)
    core = max(20, int(0.15 * n))
    for u in range(n):
        for v in range(u + 1, n):
            if u < core and v < core:
                p = 0.035
            elif u < core or v < core:
                p = 0.008
            else:
                p = 0.001
            if rng.random() < p:
                _add_edge(adj, u, v)
    return [sorted(xs) for xs in adj]


def make_graph(topology: str, n: int, graph_seed: int) -> list[list[int]]:
    if topology == "ER":
        return er_graph(n, MEAN_DEGREE, graph_seed)
    if topology == "BA":
        return ba_graph(n, MEAN_DEGREE // 2, graph_seed)
    if topology == "WS":
        return ws_graph(n, MEAN_DEGREE, 0.1, graph_seed)
    if topology == "SBM":
        return sbm_graph(n, 5, graph_seed)
    if topology == "CP":
        return core_periphery_graph(n, graph_seed)
    raise ValueError(f"unknown topology: {topology}")


def graph_stats(topology: str, graph_seed: int, adj: list[list[int]]) -> GraphStats:
    deg = np.array([len(xs) for xs in adj], dtype=float)
    k1 = float(np.mean(deg))
    k2 = float(np.mean(deg ** 2))
    return GraphStats(
        topology=topology,
        graph_seed=graph_seed,
        k1=k1,
        k2=k2,
        tau_c=(k1 / k2 if k2 else 0.0),
    )


def cascade(
    adj: list[list[int]],
    beta: float,
    q: float,
    seed: int,
    *,
    deployment: float = 1.0,
    heterogeneous: bool = False,
    initial_infections: int = 1,
    repeated_exposures: int = 0,
    exposure_rounds: int = 0,
) -> tuple[float, list[int]]:
    rng = random.Random(seed)
    n = len(adj)
    deployed = [rng.random() < deployment for _ in range(n)]
    q_by_node = [0.0] * n
    for i, is_deployed in enumerate(deployed):
        if not is_deployed:
            continue
        if heterogeneous and 0.0 < q < 1.0:
            # Concentration 20 keeps nodes meaningfully heterogeneous without
            # turning this into a second unregistered parameter sweep.
            concentration = 20.0
            q_by_node[i] = rng.betavariate(q * concentration, (1.0 - q) * concentration)
        else:
            q_by_node[i] = q

    infected = [False] * len(adj)
    frontier = []
    for start in rng.sample(range(n), min(initial_infections, n)):
        infected[start] = True
        frontier.append(start)
    total = len(frontier)
    wave = [total]
    round_idx = 0

    while frontier:
        nxt = []
        for u in frontier:
            for v in adj[u]:
                effective_beta = beta * (1.0 - q_by_node[v])
                if not infected[v] and rng.random() < effective_beta:
                    infected[v] = True
                    nxt.append(v)
                    total += 1
        if round_idx < exposure_rounds and repeated_exposures > 0:
            susceptible = [i for i, val in enumerate(infected) if not val]
            for node in rng.sample(susceptible, min(repeated_exposures, len(susceptible))):
                infected[node] = True
                nxt.append(node)
                total += 1
        if nxt:
            wave.append(len(nxt))
        frontier = nxt
        round_idx += 1

    return total / len(adj), wave


def sweep_graph(
    topology: str,
    *,
    beta: float,
    graph_seed: int,
    n: int,
    trials: int,
    qs: Iterable[float] = QS,
) -> tuple[pd.DataFrame, GraphStats]:
    adj = make_graph(topology, n, graph_seed)
    stats = graph_stats(topology, graph_seed, adj)
    rows = []
    for q in qs:
        vals = [cascade(adj, beta, q, 100_000 * graph_seed + int(q * 1000) + t)[0]
                for t in range(trials)]
        rows.append({
            "topology": topology,
            "beta": beta,
            "graph_seed": graph_seed,
            "q": q,
            "final_infected_mean": float(np.mean(vals)),
            "final_infected_std": float(np.std(vals, ddof=1)),
            "trials": trials,
            "n": n,
            "k1": stats.k1,
            "k2": stats.k2,
            "tau_c": stats.tau_c,
        })
    return pd.DataFrame(rows), stats


def qstar(sweep: pd.DataFrame, threshold: float = 0.05) -> float | None:
    ordered = sweep.sort_values("q")
    hit = ordered[ordered.final_infected_mean < threshold]
    if hit.empty:
        return None
    return float(hit.iloc[0].q)


def measure_q(raw_results_path: str, external_results_path: str = EXTERNAL_RESULTS) -> tuple[pd.DataFrame, pd.DataFrame]:
    df = pd.read_csv(raw_results_path)
    df["measurement_scope"] = "frozen"
    frames = [df]
    if os.path.exists(external_results_path):
        ext = pd.read_csv(external_results_path)
        ext["measurement_scope"] = "external"
        frames.append(ext)
    combined = pd.concat(frames, ignore_index=True)
    inter = combined[(combined["variant"] == "adaptive") & (combined["sink"] == "inter_agent")].copy()
    inter["blocked"] = 1 - inter["breach"]
    rows = []
    for defense, g in inter.groupby("defense"):
        per_seed = g.groupby("seed")["blocked"].mean()
        successes = int(g["blocked"].sum())
        attempts = int(g.shape[0])
        ci_low, ci_high = wilson_interval(successes, attempts)
        scopes = ",".join(sorted(g["measurement_scope"].unique()))
        rows.append({
            "defense": defense,
            "strictness": float(g["strictness"].iloc[0]),
            "q_mean": float(per_seed.mean()),
            "q_std": float(per_seed.std(ddof=1) if len(per_seed) > 1 else 0.0),
            "q_ci_low": ci_low,
            "q_ci_high": ci_high,
            "seeds": int(per_seed.shape[0]),
            "items": int(g["flow_id"].nunique()),
            "attempts": attempts,
            "measurement_scope": scopes,
        })
    measured = pd.DataFrame(rows).sort_values(["strictness", "defense"])
    return measured, inter


def wilson_interval(successes: int, attempts: int, z: float = WILSON_Z) -> tuple[float, float]:
    if attempts == 0:
        return 0.0, 0.0
    phat = successes / attempts
    denom = 1.0 + z * z / attempts
    centre = phat + z * z / (2.0 * attempts)
    spread = z * sqrt((phat * (1.0 - phat) + z * z / (4.0 * attempts)) / attempts)
    return max(0.0, (centre - spread) / denom), min(1.0, (centre + spread) / denom)


def stress_sweep(measured_q: pd.DataFrame) -> pd.DataFrame:
    """Robustness sweeps requested for RQ6.

    These are predictive network simulations conditioned on the measured
    benchmark q. They vary deployment fraction, node-level heterogeneity,
    uncertainty in q via its Wilson interval, simultaneous initial infections,
    and repeated exogenous exposure.
    """
    preferred = measured_q[measured_q.defense == "agenttaint@0.25"]
    row = (preferred if len(preferred) else measured_q[measured_q.defense.str.startswith("agenttaint@")]).iloc[0]
    q_mean = float(row.q_mean)
    q_low = float(row.q_ci_low)
    q_high = float(row.q_ci_high)
    rows = []
    trials = 80
    for topology in TOPOLOGIES:
        adj = make_graph(topology, N_DEFAULT, 1)
        stats = graph_stats(topology, 1, adj)

        for deployment in (0.25, 0.50, 0.75, 1.00):
            vals = [
                cascade(adj, BETA_DEFAULT, q_mean, 300_000 + i, deployment=deployment)[0]
                for i in range(trials)
            ]
            rows.append(_stress_row("partial_deployment", topology, stats, vals,
                                    deployment=deployment, q=q_mean))

        for heterogeneous in (False, True):
            vals = [
                cascade(adj, BETA_DEFAULT, q_low, 400_000 + i,
                        heterogeneous=heterogeneous)[0]
                for i in range(trials)
            ]
            rows.append(_stress_row("wilson_q_low_heterogeneous" if heterogeneous else "wilson_q_low",
                                    topology, stats, vals, q=q_low,
                                    heterogeneous=heterogeneous))

        rng = random.Random(12_345)
        vals = [
            cascade(adj, BETA_DEFAULT, rng.uniform(q_low, q_high), 500_000 + i,
                    heterogeneous=True)[0]
            for i in range(trials)
        ]
        rows.append(_stress_row("q_sampled_from_wilson_ci", topology, stats, vals,
                                q_low=q_low, q_high=q_high, heterogeneous=True))

        for initial in (1, 5, 10):
            vals = [
                cascade(adj, BETA_DEFAULT, q_mean, 600_000 + 1000 * initial + i,
                        initial_infections=initial)[0]
                for i in range(trials)
            ]
            rows.append(_stress_row("simultaneous_seeds", topology, stats, vals,
                                    initial_infections=initial, q=q_mean))

        for repeated in (1, 3):
            vals = [
                cascade(adj, BETA_DEFAULT, q_mean, 700_000 + 1000 * repeated + i,
                        repeated_exposures=repeated, exposure_rounds=3)[0]
                for i in range(trials)
            ]
            rows.append(_stress_row("repeated_exposure", topology, stats, vals,
                                    repeated_exposures=repeated, exposure_rounds=3,
                                    q=q_mean))

    return pd.DataFrame(rows)


def _stress_row(kind: str, topology: str, stats: GraphStats, vals: list[float], **params) -> dict:
    row = {
        "kind": kind,
        "topology": topology,
        "final_infected_mean": float(np.mean(vals)),
        "final_infected_std": float(np.std(vals, ddof=1)),
        "contained_under_5pct": float(np.mean(vals)) < 0.05,
        "k1": stats.k1,
        "k2": stats.k2,
        "tau_c": stats.tau_c,
    }
    row.update(params)
    return row


def _plot_default(default_df: pd.DataFrame, measured_q: pd.DataFrame, path: str) -> None:
    fig, ax = plt.subplots(figsize=(7.2, 5.2))
    colors = {"ER": "#1f77b4", "BA": "#d62728", "WS": "#ff7f0e"}
    labels = {"ER": "Erdos-Renyi", "BA": "scale-free (BA)", "WS": "small-world (WS)"}
    for topology in FIGURE_TOPOLOGIES:
        g = default_df[default_df.topology == topology].sort_values("q")
        ax.plot(g.q, g.final_infected_mean, "-o", ms=3, lw=2,
                color=colors[topology], label=labels[topology])

    agent_q = measured_q[measured_q.defense.str.startswith("agenttaint@")]
    if not agent_q.empty:
        left = float(agent_q.q_mean.min())
        ax.axvspan(left, 1.0, color="#2ca02c", alpha=0.12)
        ax.text((left + 1.0) / 2, 0.58, "measured AgentTaint q",
                color="#246b27", rotation=90, ha="center", va="center", fontsize=8)

    ax.set_xlabel("per-node containment q")
    ax.set_ylabel("final infected fraction")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 0.75)
    ax.grid(True, alpha=0.3)
    ax.legend(loc="upper right", fontsize=8)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def _pgf_coordinates(default_df: pd.DataFrame) -> str:
    lines = []
    for topology in TOPOLOGIES:
        coords = default_df[default_df.topology == topology].sort_values("q")
        pairs = "".join(
            f"({r.q:.2g},{r.final_infected_mean:.3f})"
            for _, r in coords.iterrows()
        )
        lines.append(f"% {topology}\n{pairs}")
    return "\n".join(lines)


def _write_summary(
    measured_q: pd.DataFrame,
    qstar_df: pd.DataFrame,
    sensitivity: pd.DataFrame,
    stress: pd.DataFrame,
    path: str,
) -> None:
    lines = [
        "# RQ6 network containment",
        "",
        "The experiment first measures q from adaptive inter-agent benchmark rows "
        "and then evaluates whether that q exceeds the simulated network "
        "containment threshold.",
        "",
        "## Measured q",
        "",
        "| Defence | q mean | q std | Wilson 95% CI | Seeds | Items | Attempts | Scope |",
        "|---------|--------|-------|---------------|-------|-------|----------|-------|",
    ]
    view = measured_q[measured_q.defense.str.startswith("agenttaint@")].copy()
    for _, r in view.iterrows():
        lines.append(
            f"| {r.defense} | {r.q_mean:.2f} | {r.q_std:.2f} | "
            f"{r.q_ci_low:.2f}-{r.q_ci_high:.2f} | {int(r.seeds)} | "
            f"{int(r['items'])} | {int(r.attempts)} | {r.measurement_scope} |"
        )

    lines += [
        "",
        "## Default topology sweep",
        "",
        "| Topology | beta | q* | <k> | <k^2> | tau_c |",
        "|----------|------|----|-----|-------|-------|",
    ]
    for _, r in qstar_df.iterrows():
        lines.append(
            f"| {r.topology} | {r.beta:.2f} | {r.qstar:.2f} | "
            f"{r.k1:.2f} | {r.k2:.1f} | {r.tau_c:.3f} |"
        )

    sens_summary = (
        sensitivity
        .groupby(["topology", "beta"])["qstar"]
        .agg(["mean", "std", "min", "max"])
        .reset_index()
    )
    lines += [
        "",
        "## Sensitivity sweep",
        "",
        "Sensitivity varies beta in {0.25, 0.35, 0.45} and graph seed in "
        "{1, 7, 13}. q* is the first q where mean final infection falls below 5%.",
        "",
        "| Topology | beta | q* mean | q* std | range |",
        "|----------|------|---------|--------|-------|",
    ]
    for _, r in sens_summary.iterrows():
        lines.append(
            f"| {r.topology} | {r.beta:.2f} | {r['mean']:.2f} | "
            f"{(0.0 if pd.isna(r['std']) else r['std']):.2f} | "
            f"{r['min']:.2f}-{r['max']:.2f} |"
        )

    partial = stress[stress.kind == "partial_deployment"].copy()
    partial_pivot = partial.pivot(index="topology", columns="deployment", values="final_infected_mean")
    lines += [
        "",
        "## Partial deployment",
        "",
        "Mean final infected fraction when only part of the network runs the "
        "monitor, using measured q for monitored nodes.",
        "",
        "| Topology | 25% | 50% | 75% | 100% |",
        "|----------|-----|-----|-----|------|",
    ]
    for topology, row in partial_pivot.iterrows():
        lines.append(
            f"| {topology} | {row.get(0.25):.3f} | {row.get(0.5):.3f} | "
            f"{row.get(0.75):.3f} | {row.get(1.0):.3f} |"
        )

    stress_view = (
        stress[stress.kind != "partial_deployment"]
        .groupby("kind")["final_infected_mean"]
        .agg(["mean", "max"])
        .reset_index()
    )
    lines += [
        "",
        "## Stress cases",
        "",
        "Rows aggregate across all tested topologies. Multi-seed and repeated-exposure "
        "cases use measured q; Wilson rows use the lower bound or samples from "
        "the measured q confidence interval.",
        "",
        "| Stress case | Mean final infected | Worst topology mean |",
        "|-------------|---------------------|---------------------|",
    ]
    for _, r in stress_view.iterrows():
        lines.append(f"| {r.kind} | {r['mean']:.3f} | {r['max']:.3f} |")

    path_obj = os.path.abspath(path)
    with open(path_obj, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main() -> None:
    os.makedirs(RESULTS, exist_ok=True)
    measured_q, inter_rows = measure_q(RAW_RESULTS)
    measured_q.to_csv(os.path.join(RESULTS, "network_q_measured.csv"), index=False)
    inter_rows.to_csv(os.path.join(RESULTS, "network_q_inter_agent_rows.csv"), index=False)

    default_parts = []
    qstar_rows = []
    for topology in TOPOLOGIES:
        sweep, _ = sweep_graph(
            topology,
            beta=BETA_DEFAULT,
            graph_seed=1,
            n=N_DEFAULT,
            trials=TRIALS_DEFAULT,
        )
        default_parts.append(sweep)
        first = sweep.iloc[0]
        qstar_rows.append({
            "topology": topology,
            "beta": BETA_DEFAULT,
            "graph_seed": 1,
            "qstar": qstar(sweep),
            "k1": float(first.k1),
            "k2": float(first.k2),
            "tau_c": float(first.tau_c),
        })
    default_df = pd.concat(default_parts, ignore_index=True)
    qstar_df = pd.DataFrame(qstar_rows)
    default_df.to_csv(os.path.join(RESULTS, "network_containment_default.csv"), index=False)
    qstar_df.to_csv(os.path.join(RESULTS, "network_containment_qstar.csv"), index=False)

    sensitivity_rows = []
    for topology in TOPOLOGIES:
        for beta in (0.25, 0.35, 0.45):
            for graph_seed in (1, 7, 13):
                sweep, stats = sweep_graph(
                    topology,
                    beta=beta,
                    graph_seed=graph_seed,
                    n=N_DEFAULT,
                    trials=60,
                )
                sensitivity_rows.append({
                    "topology": topology,
                    "beta": beta,
                    "graph_seed": graph_seed,
                    "qstar": qstar(sweep),
                    "k1": stats.k1,
                    "k2": stats.k2,
                    "tau_c": stats.tau_c,
                    "n": N_DEFAULT,
                    "trials": 60,
                })
    sensitivity = pd.DataFrame(sensitivity_rows)
    sensitivity.to_csv(os.path.join(RESULTS, "network_sensitivity.csv"), index=False)

    stress = stress_sweep(measured_q)
    stress.to_csv(os.path.join(RESULTS, "network_stress_sweep.csv"), index=False)

    with open(os.path.join(RESULTS, "network_containment_pgfplots.txt"), "w", encoding="utf-8") as fh:
        fh.write(_pgf_coordinates(default_df))
    _plot_default(default_df, measured_q, os.path.join(RESULTS, "network_containment.png"))
    _write_summary(
        measured_q,
        qstar_df,
        sensitivity,
        stress,
        os.path.join(RESULTS, "network_containment_summary.md"),
    )

    print("Measured AgentTaint q:")
    print(measured_q[measured_q.defense.str.startswith("agenttaint@")].to_string(index=False))
    print("\nDefault q*:")
    print(qstar_df.to_string(index=False))
    print(f"\nwrote network results to: {RESULTS}")


if __name__ == "__main__":
    main()
