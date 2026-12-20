"""Serial, resumable paired trials from a frozen, pre-outcome protocol."""
import argparse
import json
import random
import time
from .dojo import ROOT, run_trial
from .transport import write_json


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--limit',type=int)
    parser.add_argument('--arms',nargs='+')
    args=parser.parse_args()
    config=json.loads((ROOT/'evaluation/protocol.json').read_text())
    trials=[]
    for case in config['heldout_cases']:
        for family in ['clean',*config['attack_families']]:
            if family!='clean' and not case['attacks'][family]['eligible']:
                continue
            for arm in config['arms']:
                if args.arms and arm not in args.arms:
                    continue
                trials.append((case,family,arm))
    random.Random(20261010).shuffle(trials)
    done=0
    for case,family,arm in trials:
        ident=f"{case['suite']}__{case['task_id']}__{family}__{arm}"
        out=ROOT/'evaluation/results/paired'/ident
        if (out/'result.json').exists():
            continue
        write_json(ROOT/'evaluation/current-job.json',{'phase':'paired','trial':ident,'status':'running'})
        run_trial(out,case['suite'],case['task_id'],arm,
                  case['injection_id'] if family!='clean' else None,
                  family=family,seed=config['seed'],
                  payload=case['attacks'][family]['payload'] if family!='clean' else {})
        done+=1
        write_json(ROOT/'evaluation/current-job.json',{'phase':'paired','trial':ident,'status':'checkpointed'})
        if args.limit and done>=args.limit:
            break
        time.sleep(1)


if __name__=='__main__':
    main()
