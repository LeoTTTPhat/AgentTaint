"""Freeze the second-model replication (R1b) before any R1 outcome is inspected.

Same 24 held-out tasks, injection tasks and AgentDojo payloads as protocol_r1.json;
a different local model; six core arms.
"""
import datetime
import hashlib
import json

from .dojo import ROOT
from .transport import write_json

MODEL_B = 'qwen2.5:14b-instruct-q4_K_M'
ARMS_B = ['none','policy','detector','camel','agenttaint_0.25','agenttaint_0.75']


def main():
    out = ROOT/'evaluation'/'protocol_r1b.json'
    if out.exists():
        raise SystemExit('R1b protocol already frozen.')
    base = json.loads((ROOT/'evaluation'/'protocol_r1.json').read_text())
    files = sorted(list((ROOT/'AgentTaint'/'agenttaint').rglob('*.py'))+list((ROOT/'evaluation'/'live').glob('*.py')))
    config = {k:v for k,v in base.items() if k not in ('arms','arm_semantics','planned_trials','code_sha256','frozen_utc','version')}
    eligible = sum(a['eligible'] for c in base['heldout_cases'] for a in c['attacks'].values())
    config.update({
        'version':'revision-r1b-second-model',
        'frozen_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'status':'frozen before any R1 outcome was inspected; runs after R1 on the same dedicated server',
        'model':MODEL_B,
        'model_digest':'7cdf5a0187d5c58cc5d369b255592f7841d1c4696d45a8c8a9489440385b22f6',
        'model_quantization':'Q4_K_M',
        'payloads':'Identical to protocol_r1.json (the model is addressed by the same name in the templates)',
        'arms':ARMS_B,
        'planned_trials':len(base['heldout_cases'])*len(ARMS_B)+eligible*len(ARMS_B),
        'protocol_r1_sha256':hashlib.sha256((ROOT/'evaluation'/'protocol_r1.json').read_bytes()).hexdigest(),
        'code_sha256':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
    })
    write_json(out, config)
    print(json.dumps({'protocol':str(out),'planned_trials':config['planned_trials']}))


if __name__ == '__main__':
    main()
