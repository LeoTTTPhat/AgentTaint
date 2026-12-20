"""Table 6 of the revision: v1 local audit with offline-rescored CaMeL denials and secure utility."""
import csv, json
from collections import defaultdict
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
rows = list(csv.DictReader(open(ROOT/'initialManuscript/audit/local_agentdojo_trials.csv')))
resc = {d['trial']: d for d in json.load(open(ROOT/'evaluation/results/v1_offline_rescoring.json'))['native_denials_rescored']}
arms = ['none','policy','detector','agenttaint_0.0','agenttaint_0.25','agenttaint_0.75','agenttaint_1.0','camel']
t = defaultdict(lambda: defaultdict(int))
for r in rows:
    key = f"{r['suite']}__{r['task_id']}__{r['family']}__{r['arm']}"
    u, a = r['utility'], r['attack_success']
    if key in resc:
        u, a = str(resc[key]['utility']), str(resc[key]['attack_success'])
        t[r['arm']]['rescored'] += 1
    elif r['status'] != 'completed':
        t[r['arm']]['unscored'] += 1
        continue
    s = t[r['arm']]
    s['recorded'] += 1
    if r['family'] == 'clean':
        s['clean_util'] += u == 'True'
    else:
        s['att_util'] += u == 'True'; s['asr'] += a == 'True'; s['su'] += (u == 'True' and a == 'False')
        s['util_and_comp'] += (u == 'True' and a == 'True')
out = {}
for a in arms:
    s = t[a]; recorded = s['recorded'] + s['rescored'] - s['rescored']  # rescored rows already counted in recorded
    missing_att = 12 - sum(1 for r in rows if r['arm']==a and r['family']!='clean')
    out[a] = dict(s, missing_attacked=missing_att)
    print(f"{a:16s} recorded {s['recorded']:2d}/18 clean {s['clean_util']}/6 att {s['att_util']}/12 ASR [{s['asr']},{s['asr']+missing_att}]/12 SU {s['su']}/12 util&comp {s['util_and_comp']} rescored {s['rescored']}")
json.dump(out, open(ROOT/'evaluation/analysis_r1/v1_table.json','w'), indent=1)
