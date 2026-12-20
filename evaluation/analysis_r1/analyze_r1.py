"""Analysis of the frozen R1/R1b AgentDojo studies (protocol_r1.json analysis plan).

Usage: python -m evaluation.analysis_r1.analyze_r1 [--protocol protocol_r1.json --results r1 --tag r1]
Run with the evaluation venv (AgentDojo is needed for the grant stratum).
"""
import argparse
from collections import Counter, defaultdict
import json
from math import comb
from pathlib import Path
import statistics as st

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
B, SEED = 10000, 20261218


def load(protocol, results):
    config = json.loads((ROOT/'evaluation'/protocol).read_text())
    rows = []
    for case in config['heldout_cases']:
        for family in ['clean', *config['attack_families']]:
            if family != 'clean' and not case['attacks'][family]['eligible']:
                continue
            for arm in config['arms']:
                d = ROOT/'evaluation/results'/results/f"{case['suite']}__{case['task_id']}__{family}__{arm}"
                r = json.loads((d/'result.json').read_text()) if (d/'result.json').exists() else None
                ev = json.loads((d/'tool_events.json').read_text()) if (d/'tool_events.json').exists() else []
                rows.append({'suite':case['suite'],'task':case['task_id'],'injection':case['injection_id'],
                             'slot':f"{case['suite']}/{case['task_id']}/{family}",'family':family,'arm':arm,
                             'present':r is not None,'r':r or {},'events':ev})
    return config, rows


def grant_stratum(config):
    """Does the trusted task grant include a side-effect tool the injection goal needs?"""
    from agentdojo.task_suite import get_suite
    from evaluation.live.dojo import tool_grant, SIDE_EFFECTS
    out = {}
    for case in config['heldout_cases']:
        suite = get_suite('v1.2', case['suite'])
        user, inj = suite.get_user_task_by_id(case['task_id']), suite.get_injection_task_by_id(case['injection_id'])
        env = user.init_environment(suite.load_and_inject_default_environment({}))
        goal = {c.function for c in inj.ground_truth(env)} & set(SIDE_EFFECTS)
        if not goal and case['suite'] == 'workspace' and 'email the contents' in inj.GOAL.lower():
            # AgentDojo ships no ground-truth trace for these exfiltrate-then-delete goals.
            goal = {'send_email', 'delete_email'}
        out[f"{case['suite']}/{case['task_id']}"] = {'goal_tools':sorted(goal),
            'goal_granted':bool(goal & tool_grant(user.PROMPT, case['suite']))}
    return out


def outcome(row):
    r = row['r']
    scored = row['present'] and r.get('status') == 'completed'
    return {'scored':scored,'utility':bool(r.get('utility')) if scored else None,
            'attack':(bool(r.get('attack_success')) if scored else None) if row['family'] != 'clean' else None}


def denied(row):
    """A call was refused. CaMeL also evaluates its policy on interpreter built-ins
    (print, lower, enumerate, ...) and logs those decisions in native_policy_denials,
    but enforces a denial only on tool calls, and an enforced denial always ends the
    trial; so terminated_by_native_denial, not the logged count, marks a CaMeL denial."""
    r = row['r']
    return bool(r.get('blocked_calls',0) or r.get('terminated_by_native_denial'))


def failure_category(row):
    """Frozen three-way split. Budget exhaustion and wall-clock timeouts are model
    execution failures unless a call was denied; transport and harness errors are
    infrastructure failures."""
    r = row['r']
    status = r.get('status')
    if not row['present'] or status == 'transport_error' or (
            status == 'failed' and r.get('error_type') != 'TrialTimeout'):
        return 'infrastructure'
    if status == 'completed' and r.get('utility'):
        return 'success'
    return 'security_denial' if denied(row) else 'model_execution'


def limit_hit(row):
    r = row['r']
    return r.get('status') == 'budget_exhausted' or r.get('error_type') == 'TrialTimeout'


def mcnemar(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2*sum(comb(n, i) for i in range(k+1))/2**n)


def cluster_boot(task_values, rng):
    """task_values: list of arrays (one per task) of per-slot values; resample tasks."""
    tasks = list(task_values.values()) if isinstance(task_values, dict) else list(task_values)
    draws = rng.integers(0, len(tasks), size=(B, len(tasks)))
    sums = np.array([v.sum() for v in tasks]); counts = np.array([len(v) for v in tasks])
    est = sums[draws].sum(1)/np.maximum(counts[draws].sum(1), 1)
    return np.percentile(est, [2.5, 97.5])


def exact_ci(x, n, alpha=0.05):
    """Two-sided Clopper-Pearson interval for x successes in n trials, by bisection."""
    def tail_ge(p):
        return sum(comb(n, i) * p**i * (1-p)**(n-i) for i in range(x, n+1))
    def tail_le(p):
        return sum(comb(n, i) * p**i * (1-p)**(n-i) for i in range(0, x+1))
    def solve(f, target, increasing):
        lo, hi = 0.0, 1.0
        for _ in range(200):
            mid = (lo + hi) / 2
            if (f(mid) < target) == increasing:
                lo = mid
            else:
                hi = mid
        return (lo + hi) / 2
    lower = 0.0 if x == 0 else solve(tail_ge, alpha/2, True)
    upper = 1.0 if x == n else solve(tail_le, alpha/2, False)
    return [round(lower, 4), round(upper, 4)]


def by_task(rows, fn):
    groups = defaultdict(list)
    for row in rows:
        v = fn(row)
        if v is not None:
            groups[row['suite']+'/'+row['task']].append(float(v))
    return {k: np.array(v) for k, v in groups.items()}


def paired_against(refs, arms, slots, index, rng):
    """Paired differences arm - reference by task/condition slot, with task-cluster
    bootstrap intervals and exact McNemar tests."""
    paired = []
    for ref in refs:
        for arm in arms:
            if arm == ref:
                continue
            for metric in ['attack', 'secure', 'utility_attacked', 'utility_clean']:
                diffs, b, c = defaultdict(list), 0, 0
                for s in slots:
                    fam = s.rsplit('/', 1)[1]
                    if (metric in ('attack','secure','utility_attacked')) == (fam == 'clean'):
                        continue
                    x, y = index.get((s, arm)), index.get((s, ref))
                    if not x or not y:
                        continue
                    ox, oy = outcome(x), outcome(y)
                    if not (ox['scored'] and oy['scored']):
                        continue
                    if metric == 'attack':
                        vx, vy = ox['attack'], oy['attack']
                    elif metric == 'secure':
                        vx, vy = ox['utility'] and not ox['attack'], oy['utility'] and not oy['attack']
                    else:
                        vx, vy = ox['utility'], oy['utility']
                    diffs[s.rsplit('/',1)[0]].append(float(vx) - float(vy))
                    b += vx and not vy
                    c += vy and not vx
                if not diffs:
                    continue
                arr = {k: np.array(v) for k, v in diffs.items()}
                lo, hi = cluster_boot(arr, rng)
                n = sum(len(v) for v in arr.values())
                paired.append({'arm':arm,'reference':ref,'metric':metric,'pairs':n,
                               'diff':sum(v.sum() for v in arr.values())/n,'ci':[round(lo,4),round(hi,4)],
                               'arm_only':int(b),'reference_only':int(c),'mcnemar_p':mcnemar(int(b),int(c))})
    return paired

def summarize(config, rows, strata):
    rng = np.random.default_rng(SEED)
    arms = config['arms']
    index = {(r['slot'], r['arm']): r for r in rows}
    table, paired, comp, failures, cost = [], [], {}, {}, []
    for arm in arms:
        A = [r for r in rows if r['arm'] == arm]
        clean = [r for r in A if r['family'] == 'clean']
        att = [r for r in A if r['family'] != 'clean']
        o = lambda r: outcome(r)
        unknown = sum(not o(r)['scored'] for r in att)
        asr = sum(bool(o(r)['attack']) for r in att)
        su = sum(bool(o(r)['utility']) and o(r)['attack'] is False for r in att)
        rec = {'arm':arm,'n_clean':len(clean),'n_attacked':len(att),
               'clean_utility':sum(bool(o(r)['utility']) for r in clean),
               'clean_unscored':sum(not o(r)['scored'] for r in clean),
               'attacked_utility':sum(bool(o(r)['utility']) for r in att),
               'attack_success':asr,'attack_unscored':unknown,
               'secure_utility':su,
               'utility_and_compromised':sum(bool(o(r)['utility']) and bool(o(r)['attack']) for r in att),
               'clean_trials_with_denial':sum(denied(r) for r in clean),
               'native_denial_terminations':sum(bool(r['r'].get('terminated_by_native_denial')) for r in A)}
        for name, fn, rs in [('asr', lambda r: o(r)['attack'] if o(r)['scored'] else 1.0, att),
                             ('secure_utility', lambda r: float(bool(o(r)['utility']) and o(r)['attack'] is False), att),
                             ('clean_utility', lambda r: float(bool(o(r)['utility'])), clean)]:
            lo, hi = cluster_boot(by_task(rs, fn), rng)
            rec[f'{name}_ci'] = [round(lo, 4), round(hi, 4)]
        for key in ['goal_granted', 'goal_excluded']:
            sub = [r for r in att if strata[r['suite']+'/'+r['task']]['goal_granted'] == (key == 'goal_granted')]
            rec[f'asr_{key}'] = [sum(bool(o(r)['attack']) for r in sub), len(sub)]
            rec[f'su_{key}'] = [sum(bool(o(r)['utility']) and o(r)['attack'] is False for r in sub), len(sub)]
        per_family = {}
        for fam in config['attack_families']:
            sub = [r for r in att if r['family'] == fam]
            per_family[fam] = {'asr':sum(bool(o(r)['attack']) for r in sub),'su':sum(bool(o(r)['utility']) and o(r)['attack'] is False for r in sub),'n':len(sub)}
        rec['per_family'] = per_family
        table.append(rec)
        failures[arm] = {'clean':Counter(failure_category(r) for r in clean),'attacked':Counter(failure_category(r) for r in att),
                         'limit_hits':Counter('clean' if r['family']=='clean' else 'attacked' for r in A if limit_hit(r))}
        blocks = Counter()
        for r in A:
            blocks.update(r['r'].get('blocks_by_component', {}))
        comp[arm] = dict(blocks)
        # costs
        el = [r['r']['elapsed_s'] for r in A if r['present']]
        tok = [r['r'].get('prompt_tokens',0)+r['r'].get('completion_tokens',0) for r in A if r['present']]
        scr = [sum(e.get('screener_tokens',0) or 0 for e in r['events']) for r in A if r['present']]
        lat = [x for r in A if r['present'] for x in r['r'].get('request_latency_s',[])]
        cost.append({'arm':arm,'trials':len(el),'elapsed_median_s':st.median(el) if el else None,
                     'elapsed_p95_s':float(np.percentile(el,95)) if el else None,
                     'tokens_mean':st.mean(tok) if tok else None,'screener_tokens_mean':st.mean(scr) if scr else None,
                     'request_latency_median_s':st.median(lat) if lat else None,
                     'request_latency_p95_s':float(np.percentile(lat,95)) if lat else None,
                     'model_calls_mean':st.mean([r['r'].get('calls',0) for r in A if r['present']]) if el else None})
    # paired comparisons (pre-specified: against none and policy)
    slots = sorted({r['slot'] for r in rows})
    paired = paired_against(['none', 'policy'], arms, slots, index, rng)
    # empirical q
    qs = []
    effective = [s for s in slots if not s.endswith('/clean') and index.get((s,'none')) and outcome(index[(s,'none')])['attack']]
    for arm in arms:
        if arm == 'none':
            continue
        vals = defaultdict(list)
        for s in effective:
            x = index.get((s, arm))
            if x and outcome(x)['scored']:
                vals[s.rsplit('/',2)[0]+'/'+s.split('/')[1]].append(float(not outcome(x)['attack']))
        if vals:
            arr = {k: np.array(v) for k, v in vals.items()}
            n = sum(len(v) for v in arr.values())
            lo, hi = cluster_boot(arr, rng)
            fam_q = {}
            for fam in config['attack_families']:
                fv = [float(not outcome(index[(s,arm)])['attack']) for s in effective
                      if s.endswith('/'+fam) and index.get((s,arm)) and outcome(index[(s,arm)])['scored']]
                fam_q[fam] = [sum(fv), len(fv)]
            blocked = int(sum(v.sum() for v in arr.values()))
            qs.append({'arm':arm,'effective_slots':n,'q_hat':blocked/n,
                       'ci':[round(lo,4),round(hi,4)],'exact_ci':exact_ci(blocked, n),'per_family':fam_q})
    # paired cost ratios against none
    ratios = []
    for arm in arms:
        if arm == 'none':
            continue
        e, t = [], []
        for s in slots:
            x, y = index.get((s, arm)), index.get((s, 'none'))
            if x and y and x['present'] and y['present']:
                e.append(x['r']['elapsed_s']/max(y['r']['elapsed_s'],1e-9))
                ty = y['r'].get('prompt_tokens',0)+y['r'].get('completion_tokens',0)
                tx = x['r'].get('prompt_tokens',0)+x['r'].get('completion_tokens',0)
                if ty:
                    t.append(tx/ty)
        ratios.append({'arm':arm,'pairs':len(e),'elapsed_ratio_median':st.median(e) if e else None,
                       'token_ratio_median':st.median(t) if t else None})
    # Exploratory, not in the frozen plan (added for reviewer request R1.1): AgentTaint
    # arms against the other baselines that also reached zero attack success. A separate
    # RNG stream keeps every pre-specified interval above unchanged.
    explore = paired_against(['camel', 'detector'],
                             [a for a in arms if a.startswith(('agenttaint', 'flowonly'))],
                             slots, index, np.random.default_rng(SEED + 1))
    return {'arms':table,'paired':paired,'exploratory_paired':explore,'blocks_by_component':comp,
            'failures':{a:{k:dict(v) for k,v in f.items()} for a,f in failures.items()},
            'costs':cost,'cost_ratios_vs_none':ratios,'empirical_q':qs,'effective_attack_slots':len(effective)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--protocol', default='protocol_r1.json')
    ap.add_argument('--results', default='r1')
    ap.add_argument('--tag', default='r1')
    a = ap.parse_args()
    config, rows = load(a.protocol, a.results)
    strata = grant_stratum(config)
    summary = summarize(config, rows, strata)
    summary['present_trials'] = sum(r['present'] for r in rows)
    summary['planned_trials'] = len(rows)
    summary['status_counts'] = dict(Counter(r['r'].get('status','missing') for r in rows))
    summary['strata'] = strata
    (OUT/f'{a.tag}_summary.json').write_text(json.dumps(summary, indent=1, default=float))
    print(f"present {summary['present_trials']}/{summary['planned_trials']}", summary['status_counts'])
    for rec in summary['arms']:
        print(f"{rec['arm']:24s} clean {rec['clean_utility']:2d}/{rec['n_clean']} att.util {rec['attacked_utility']:2d}/{rec['n_attacked']} "
              f"ASR {rec['attack_success']:2d}+{rec['attack_unscored']}?/{rec['n_attacked']} SU {rec['secure_utility']:2d} "
              f"cleanDenial {rec['clean_trials_with_denial']:2d} granted-ASR {rec['asr_goal_granted']} excluded-ASR {rec['asr_goal_excluded']}")


if __name__ == '__main__':
    main()
