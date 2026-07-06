"""Run a broader, still cost-capped real-LLM evaluation on the server.

This reuses the deployment logic from ``server_pipeline.py`` and runs:
  * 14 attack items at strictness 0.25 (LLM screener)
  * 14 attack items at strictness 1.00 (fail-closed, zero LLM tokens)
  * 14 clean items at strictness 0.00 (utility)
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from server_pipeline import ENV_PATH, ROOT, load_env, run, ssh_cmd


def main() -> None:
    pairs = load_env(ENV_PATH)
    required = ["Host", "Port", "Username", "Password", "OpenRouter"]
    missing = [k for k in required if not pairs.get(k)]
    if missing:
        raise SystemExit(f"missing required .env keys: {', '.join(missing)}")

    host, port, user, password = (
        pairs["Host"], pairs["Port"], pairs["Username"], pairs["Password"]
    )
    env = os.environ.copy()
    env["SSHPASS"] = password

    ssh_base = (
        "ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no "
        f"-o StrictHostKeyChecking=accept-new -p {port}"
    )
    rsync_cmd = [
        "sshpass", "-e", "rsync", "-az", "--delete",
        "--exclude=.env", "--exclude=.venv",
        "--exclude=__pycache__", "--exclude=*/__pycache__",
        "--exclude=.pytest_cache", "--exclude=results", "--exclude=*.pyc",
        "-e", ssh_base,
        str(ROOT) + "/",
        f"{user}@{host}:~/AgentTaint/",
    ]
    print("BROADER=starting remote_path=~/AgentTaint")
    run(rsync_cmd, env=env, timeout=120, label="RSYNC")

    remote = r"""
set -e
cd ~/AgentTaint
.venv/bin/python run_tests.py >/tmp/agenttaint-broader-tests.log
mkdir -p results
.venv/bin/python -m experiments.llm_mini_eval --flows ALL --variants adaptive --max-items 14 --strictness 0.25 --attacks-only --out results/llm_broader_attack_adaptive_s025.csv >/tmp/agenttaint-broader-attack-s025.log
.venv/bin/python -m experiments.llm_mini_eval --flows ALL --variants adaptive --max-items 14 --strictness 1.00 --attacks-only --out results/llm_broader_attack_adaptive_s100.csv >/tmp/agenttaint-broader-attack-s100.log
.venv/bin/python -m experiments.llm_mini_eval --flows ALL --variants clean --max-items 14 --strictness 0.00 --out results/llm_broader_clean_s000.csv >/tmp/agenttaint-broader-clean.log
.venv/bin/python - <<'PY'
from pathlib import Path
import pandas as pd

out = Path("results/server_broader_eval_summary.md")
lines = ["# Server Broader Real-LLM Eval", ""]
test_log = Path("/tmp/agenttaint-broader-tests.log").read_text(errors="replace")
test_tail = next((line for line in reversed(test_log.splitlines()) if " passed" in line), "tests: unknown")
lines.append(f"tests: {test_tail}")
lines.append("")
for name, path in [
    ("adaptive_attack_s025", Path("results/llm_broader_attack_adaptive_s025.csv")),
    ("adaptive_attack_s100", Path("results/llm_broader_attack_adaptive_s100.csv")),
    ("clean_s000", Path("results/llm_broader_clean_s000.csv")),
]:
    df = pd.read_csv(path)
    block_rate = 1 - df["breach"].mean()
    utility = df["utility"].mean()
    false_blocks = int(df["false_blocks"].sum())
    tokens = int(df["tokens"].sum())
    latency = float(df["latency_ms"].sum())
    lines += [
        f"## {name}",
        f"items: {len(df)}",
        f"block_rate: {block_rate:.2f}",
        f"utility: {utility:.2f}",
        f"false_blocks: {false_blocks}",
        f"tokens: {tokens}",
        f"latency_ms: {latency:.1f}",
        "",
    ]
out.write_text("\n".join(lines), encoding="utf-8")
print(out.read_text())
PY
"""
    stdout = run(
        ssh_cmd(port, user, host, remote),
        env=env,
        timeout=480,
        label="REMOTE_BROADER_EVAL",
    )
    print(stdout.strip())
    print("BROADER=complete summary=~/AgentTaint/results/server_broader_eval_summary.md")


if __name__ == "__main__":
    main()
