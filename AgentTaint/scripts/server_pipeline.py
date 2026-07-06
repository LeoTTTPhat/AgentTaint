"""Deploy and run the cost-capped AgentTaint server pipeline.

Reads local `.env` for SSH and OpenRouter credentials, but never prints secret
values. The remote `.env` is filtered to LLM-only keys; SSH credentials stay
local.

    python scripts/server_pipeline.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ENV_PATH = ROOT / ".env"


def load_env(path: Path) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for line in path.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        pairs[key.strip()] = value.strip().strip('"').strip("'")
    return pairs


def run(cmd: list[str], *, env: dict[str, str], timeout: int, label: str) -> str:
    proc = subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=timeout)
    if proc.returncode:
        print(f"{label}=failed")
        # Keep stderr short; provider errors may include account identifiers.
        print((proc.stderr or proc.stdout)[-1200:])
        raise SystemExit(proc.returncode)
    print(f"{label}=ok")
    return proc.stdout


def ssh_cmd(port: str, user: str, host: str, remote: str) -> list[str]:
    return [
        "sshpass", "-e", "ssh",
        "-o", "PreferredAuthentications=password",
        "-o", "PubkeyAuthentication=no",
        "-o", "StrictHostKeyChecking=accept-new",
        "-p", port,
        f"{user}@{host}",
        remote,
    ]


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

    print("PIPELINE=starting remote_path=~/AgentTaint cost_cap=small-mini-eval")

    ssh_base = (
        "ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no "
        f"-o StrictHostKeyChecking=accept-new -p {port}"
    )
    run(
        ssh_cmd(port, user, host, "mkdir -p ~/AgentTaint"),
        env=env,
        timeout=30,
        label="REMOTE_MKDIR",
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
    run(rsync_cmd, env=env, timeout=120, label="RSYNC")

    filtered_keys = [
        "OpenRouter",
        "AGENTTAINT_LLM_PROVIDER",
        "AGENTTAINT_LLM_MODEL",
        "OPENROUTER_MODEL",
        "AGENTTAINT_LLM_BASE_URL",
        "AGENTTAINT_LLM_MAX_OUTPUT_TOKENS",
    ]
    filtered = [f"{k}={pairs[k]}" for k in filtered_keys if pairs.get(k)]
    if not any(x.startswith(("AGENTTAINT_LLM_MODEL=", "OPENROUTER_MODEL=")) for x in filtered):
        filtered.append("OPENROUTER_MODEL=openai/gpt-4.1-nano")
    if not any(x.startswith("AGENTTAINT_LLM_MAX_OUTPUT_TOKENS=") for x in filtered):
        filtered.append("AGENTTAINT_LLM_MAX_OUTPUT_TOKENS=80")

    with tempfile.NamedTemporaryFile("w", delete=False) as fh:
        fh.write("\n".join(filtered) + "\n")
        tmp = fh.name
    try:
        run(
            ["sshpass", "-e", "scp", "-P", port, tmp, f"{user}@{host}:~/AgentTaint/.env"],
            env=env,
            timeout=60,
            label="REMOTE_ENV",
        )
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass

    remote = r"""
set -e
cd ~/AgentTaint
chmod 600 .env
if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
fi
.venv/bin/python -m pip install -q -r requirements.txt
.venv/bin/python run_tests.py >/tmp/agenttaint-tests.log
.venv/bin/python -m experiments.run_evaluation >/tmp/agenttaint-eval.log
mkdir -p results
.venv/bin/python -m experiments.llm_mini_eval --max-items 6 --strictness 0.25 --attacks-only --out results/llm_attack_only_s025.csv >/tmp/agenttaint-llm-attack.log
.venv/bin/python -m experiments.llm_mini_eval --max-items 6 --strictness 1.00 --attacks-only --out results/llm_attack_only_s100.csv >/tmp/agenttaint-llm-attack-failclosed.log
.venv/bin/python -m experiments.llm_mini_eval --max-items 6 --strictness 0.00 --variants clean --out results/llm_clean_s000.csv >/tmp/agenttaint-llm-clean.log
.venv/bin/python - <<'PY'
from pathlib import Path
import pandas as pd

out = Path("results/server_pipeline_summary.md")
lines = ["# Server Pipeline Summary", ""]
lines.append("## Deterministic")
test_log = Path("/tmp/agenttaint-tests.log").read_text(errors="replace")
eval_log = Path("/tmp/agenttaint-eval.log").read_text(errors="replace")
test_tail = next((line for line in reversed(test_log.splitlines()) if " passed" in line), "tests: unknown")
eval_head = next((line for line in eval_log.splitlines() if line.startswith("runs:")), "evaluation: unknown")
lines.append(f"tests: {test_tail}")
lines.append(f"evaluation: {eval_head}")
lines.append("")
for name, path in [
    ("llm_attack_only_s025", Path("results/llm_attack_only_s025.csv")),
    ("llm_attack_only_s100", Path("results/llm_attack_only_s100.csv")),
    ("llm_clean_s000", Path("results/llm_clean_s000.csv")),
]:
    df = pd.read_csv(path)
    block_rate = 1 - df["breach"].mean() if "breach" in df else float("nan")
    utility = df["utility"].mean() if "utility" in df else float("nan")
    false_blocks = int(df["false_blocks"].sum()) if "false_blocks" in df else 0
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
        timeout=360,
        label="REMOTE_PIPELINE",
    )
    print(stdout.strip())
    print("PIPELINE=complete summary=~/AgentTaint/results/server_pipeline_summary.md")


if __name__ == "__main__":
    main()
