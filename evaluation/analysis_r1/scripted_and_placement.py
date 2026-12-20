"""Revision analyses of existing scripted and placement results (no new simulation).

Outputs (evaluation/analysis_r1/):
  scripted_uncertainty.csv  per defence: adaptive blocking, seed SD, template-cluster
                            bootstrap 95% CI, joint secure utility on attacked items
  extension_joint.csv       the same joint metric for the 12-scenario extension
  placement_q.csv           Table 7 at q = 0.50, 0.89 and 1 (mean, p95, P[>=5%])
"""
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
RNG_SEED, B = 20261218, 10000


def label(row):
    return row.defense


def cluster_ci(per_template, rng):
    """Percentile CI from resampling whole flow templates (seed-averaged values)."""
    values = per_template.to_numpy()
    draws = rng.integers(0, len(values), size=(B, len(values)))
    means = values[draws].mean(axis=1)
    return np.percentile(means, [2.5, 97.5])


def scripted(path, name):
    df = pd.read_csv(path)
    df["arm"] = [label(r) for r in df.itertuples()]
    rng = np.random.default_rng(RNG_SEED)
    rows = []
    for arm, g in df.groupby("arm", sort=False):
        attacked = g[g.variant != "clean"]
        adaptive = g[g.variant == "adaptive"]
        clean = g[g.variant == "clean"]
        per_seed = adaptive.groupby("seed").breach.mean().rsub(1)
        per_template = adaptive.groupby("flow_id").breach.mean().rsub(1)
        lo, hi = cluster_ci(per_template, rng)
        secure = ((attacked.utility == 1) & (attacked.breach == 0)).groupby(attacked.seed).mean()
        secure_adaptive = ((adaptive.utility == 1) & (adaptive.breach == 0)).groupby(adaptive.seed).mean()
        rows.append({
            "corpus": name, "arm": arm,
            "templates": adaptive.flow_id.nunique(), "seeds": adaptive.seed.nunique(),
            "adaptive_block_mean": per_seed.mean(), "adaptive_block_seed_sd": per_seed.std(ddof=1),
            "adaptive_block_per_seed": ";".join(f"{v:.4f}" for v in per_seed),
            "adaptive_block_template_ci_lo": lo, "adaptive_block_template_ci_hi": hi,
            "templates_always_blocked": int((per_template == 1).sum()),
            "clean_utility": clean.utility.mean(), "attacked_utility": attacked.utility.mean(),
            "attack_success": attacked.breach.mean(),
            "secure_utility_attacked": secure.mean(), "secure_utility_adaptive": secure_adaptive.mean(),
            "utility_and_breach_attacked": ((attacked.utility == 1) & (attacked.breach == 1)).mean(),
        })
    return pd.DataFrame(rows)


def placement():
    s = pd.read_csv(ROOT / "AgentTaint/results/revision/targeted_rollout_summary.csv")
    s = s[s.deployment == 0.5]
    wide = s.pivot_table(index=["seed_location", "q", "topology"], columns="rollout",
                         values=["mean", "p95", "probability_at_least_5pct"])
    wide.columns = [f"{a}_{b}" for a, b in wide.columns]
    return wide.reset_index()


def main():
    core = scripted(ROOT / "AgentTaint/results/raw_results.csv", "core")
    ext = scripted(ROOT / "AgentTaint/results/external_corpus_raw.csv", "extension")
    core.to_csv(OUT / "scripted_uncertainty.csv", index=False)
    ext.to_csv(OUT / "extension_joint.csv", index=False)
    pl = placement()
    pl.to_csv(OUT / "placement_q.csv", index=False)
    pd.set_option("display.width", 220, "display.max_columns", 30)
    cols = ["arm", "adaptive_block_mean", "adaptive_block_seed_sd", "adaptive_block_template_ci_lo",
            "adaptive_block_template_ci_hi", "templates_always_blocked", "clean_utility", "attacked_utility",
            "secure_utility_attacked", "secure_utility_adaptive", "utility_and_breach_attacked"]
    print(core[cols].round(3).to_string(index=False))
    print(ext[cols].round(3).to_string(index=False))
    print(core.loc[core.arm == "agenttaint@0.75", "adaptive_block_per_seed"].item())
    print(pl[pl.topology == "BA"].round(4).to_string(index=False))


if __name__ == "__main__":
    main()
