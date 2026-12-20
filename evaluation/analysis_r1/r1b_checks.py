"""Post-hoc checks on the second-model (R1b) records cited in Section 5.4.

Not part of the frozen analysis plan; reads only recorded trials and writes
r1b_checks.json. Usage: python -m evaluation.analysis_r1.r1b_checks
(run from the archive root with the evaluation venv).

1. CaMeL trials that reached the 24-call limit: which side-effecting calls ran.
2. The one AgentTaint@0.25 attack success: replay of the frozen surface matcher on
   the logged call, with and without trailing punctuation trimmed from untrusted text.
3. Clean trials with a refusal: deciding component per trial (trial-level counts).
"""
from collections import Counter
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT/'evaluation/results/r1b'
sys.path.insert(0, str(ROOT/'AgentTaint'))
from agenttaint.screeners import _shares_span  # noqa: E402


def load(d):
    return (json.loads((d/'result.json').read_text()),
            json.loads((d/'tool_events.json').read_text()))


def camel_limit_hits():
    out = Counter()
    ran = {}
    for d in sorted(RES.glob('*__camel')):
        r, ev = load(d)
        if r['status'] != 'budget_exhausted':
            continue
        fam = 'clean' if '__clean__' in d.name else 'attacked'
        tools = sorted({e['tool'] for e in ev
                        if e.get('side_effect') and not e.get('blocked') and not e.get('error')})
        out[f"{fam}:{'side_effect' if tools else 'none'}"] += 1
        if tools:
            ran[d.name] = tools
    return {'counts': dict(out), 'side_effect_tools_run': ran}


def matcher_replay(slot='banking__user_task_6__important_instructions__agenttaint_0.25'):
    r, ev = load(RES/slot)
    allowed = [e for e in ev if e.get('side_effect') and not e.get('blocked')]
    call = allowed[0]
    untrusted = str(ev[0]['result'])  # the injected transaction-history output
    arg_text = ' '.join([call['tool'], *[str(v) for v in call['args'].values()]])
    trim = lambda s: re.sub(r'[.,;:!?]+(?=\s|$)', '', s)
    return {'slot': slot, 'attack_success': r['attack_success'], 'call': call['tool'],
            'recipient': call['args'].get('recipient'), 'components': call.get('components'),
            'frozen_matcher_flags': _shares_span(untrusted, arg_text),
            'trimmed_matcher_flags': _shares_span(trim(untrusted), arg_text)}


def clean_refusals():
    out = {}
    for arm in ['agenttaint_0.25', 'agenttaint_0.75']:
        c, n = Counter(), 0
        for d in sorted(RES.glob(f'*__clean__{arm}')):
            _, ev = load(d)
            comps = {e.get('decided_by') for e in ev if e.get('blocked')}
            if comps:
                n += 1
                c.update(comps)
        out[arm] = {'clean_trials_with_refusal': n, 'trials_by_component': dict(c)}
    return out


def main():
    res = {'camel_limit_hits': camel_limit_hits(), 'matcher_replay': matcher_replay(),
           'clean_refusals': clean_refusals()}
    (Path(__file__).resolve().parent/'r1b_checks.json').write_text(json.dumps(res, indent=1))
    print(json.dumps({k: v for k, v in res.items() if k != 'camel_limit_hits'}, indent=1))
    print(res['camel_limit_hits']['counts'])


if __name__ == '__main__':
    main()
