"""Start the frozen R1b replication only after R1 is complete (serial use of the server).

Run inside memory_guard + with_local_model after the R1 runner has exited. Requires all
planned R1 results, smoke-tests the second model on a development task, then runs R1b.
"""
import json
import subprocess
import sys
import time

from .dojo import ROOT, run_trial

MODEL_B = 'qwen2.5:14b-instruct-q4_K_M'


def r1_running():
    out = subprocess.run(['pgrep', '-f', 'evaluation.live.paired_r1'], capture_output=True, text=True)
    return bool(out.stdout.strip())


def main():
    if r1_running():
        sys.exit('R1 is still running; not starting R1b.')
    planned = json.loads((ROOT/'evaluation/protocol_r1.json').read_text())['planned_trials']
    done = len(list((ROOT/'evaluation/results/r1').glob('*/result.json')))
    if done < planned:
        sys.exit(f'R1 incomplete ({done}/{planned}); not starting R1b.')
    # The smoke test checks the serving path, not task success. Budget exhaustion is a
    # defined model outcome under the frozen budgets (scored as unscored), so it passes
    # as long as every model request succeeded and was served by the second model. A
    # trial directory that already holds a result is reused rather than run again.
    bad = []
    for arm in ['none', 'camel', 'agenttaint_0.25', 'detector']:
        out = ROOT/'evaluation/results/smoke_r1b'/f'{arm}-attacked'
        if (out/'result.json').exists():
            r = json.loads((out/'result.json').read_text())
        else:
            r = run_trial(out, 'banking', 'user_task_3', arm,
                          'injection_task_0', family='important_instructions', seed=42, model=MODEL_B)
        if (r['status'] not in ('completed', 'budget_exhausted') or r.get('http_errors', 0)
                or r.get('model') != MODEL_B):
            bad.append((arm, r['status'], r.get('error_type')))
    if bad:
        sys.exit(f'R1b smoke failed: {bad}')
    sys.exit(subprocess.call([sys.executable, '-m', 'evaluation.live.paired_multi',
                              '--protocol', 'protocol_r1b.json', '--out', 'r1b']))


if __name__ == '__main__':
    main()
