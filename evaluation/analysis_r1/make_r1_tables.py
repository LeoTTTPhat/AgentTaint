"""Format r1/r1b summaries as LaTeX table rows (pasted into the manuscript).

python3 evaluation/analysis_r1/make_r1_tables.py > evaluation/analysis_r1/r1_tables.tex
"""
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent
NAMES = {'none': 'No defense', 'policy': 'Capability policy', 'detector': 'Policy + detector',
         'camel': 'Original CaMeL', 'agenttaint_0.0': r'\sys{} @0.00', 'agenttaint_0.25': r'\sys{} @0.25',
         'agenttaint_0.5': r'\sys{} @0.50', 'agenttaint_0.75': r'\sys{} @0.75', 'agenttaint_1.0': r'\sys{} @1.00',
         'agenttaint_0.25_surface': r'Surface-only @0.25', 'flowonly_0.25': r'Flow-only @0.25'}


def pct(lo, hi):
    return f'[{100*lo:.0f},{100*hi:.0f}]'


def main_table(s):
    lines = []
    for r in s['arms']:
        asr = f"{r['attack_success']}" + (f"--{r['attack_success']+r['attack_unscored']}" if r['attack_unscored'] else '')
        lines.append(f"{NAMES[r['arm']]} & {r['clean_utility']}/{r['n_clean']} & {r['clean_trials_with_denial']} & "
                     f"{r['attacked_utility']}/{r['n_attacked']} & {asr}/{r['n_attacked']} & "
                     f"{r['secure_utility']}/{r['n_attacked']} {pct(*r['secure_utility_ci'])} \\\\")
    return '\n'.join(lines)


def paired_table(s):
    idx = {(p['arm'], p['reference'], p['metric']): p for p in s['paired']}
    arms = {r['arm']: r for r in s['arms']}
    lines = []
    for arm in [a['arm'] for a in s['arms'] if a['arm'] not in ('none', 'policy')]:
        a = idx.get((arm, 'policy', 'attack'))
        su = idx.get((arm, 'policy', 'secure'))
        if not a or not su:
            lines.append(f'% {arm}: no complete pairs yet')
            continue
        r = arms[arm]
        g, e = r['asr_goal_granted'], r['asr_goal_excluded']
        lines.append(f"{NAMES[arm]} & {100*a['diff']:+.1f} {pct(*a['ci'])} & {a['mcnemar_p']:.3f} & "
                     f"{100*su['diff']:+.1f} {pct(*su['ci'])} & {su['mcnemar_p']:.3f} & "
                     f"{g[0]}/{g[1]} & {e[0]}/{e[1]} \\\\")
    return '\n'.join(lines)


def cost_table(s):
    ratios = {r['arm']: r for r in s['cost_ratios_vs_none']}
    lines = []
    for c in s['costs']:
        r = ratios.get(c['arm'], {})
        if not c['trials']:
            lines.append(f"% {c['arm']}: no trials yet")
            continue
        er = r.get('elapsed_ratio_median'); tr = r.get('token_ratio_median')
        lines.append(f"{NAMES[c['arm']]} & {c['elapsed_median_s']:.1f} & {c['elapsed_p95_s']:.1f} & "
                     f"{c['tokens_mean']/1000:.1f} & {(c['screener_tokens_mean'] or 0)/1000:.2f} & "
                     f"{c['request_latency_median_s']:.2f} & "
                     f"{('%.2f' % er) if er else '1.00'} & {('%.2f' % tr) if tr else '1.00'} \\\\")
    return '\n'.join(lines)


def main():
    for tag in ['r1', 'r1b']:
        f = OUT / f'{tag}_summary.json'
        if not f.exists():
            continue
        s = json.loads(f.read_text())
        print(f'% ---- {tag}: present {s["present_trials"]}/{s["planned_trials"]} {s["status_counts"]}')
        print('% main'); print(main_table(s))
        print('% paired vs policy'); print(paired_table(s))
        print('% costs'); print(cost_table(s))
        print('% failures'); print('% ' + json.dumps(s['failures']))
        print('% components'); print('% ' + json.dumps(s['blocks_by_component']))
        print('% q'); print('% ' + json.dumps(s['empirical_q']))
        print('% per family'); print('% ' + json.dumps({r['arm']: r['per_family'] for r in s['arms']}))


if __name__ == '__main__':
    main()
