"""Serial, resumable trials for any frozen R1-style protocol (used for R1b)."""
import argparse
import json
import random
import time

from .dojo import ROOT, run_trial
from .transport import write_json


def planned(protocol='protocol_r1.json'):
    config = json.loads((ROOT/'evaluation'/protocol).read_text())
    trials = []
    for case in config['heldout_cases']:
        for family in ['clean',*config['attack_families']]:
            if family != 'clean' and not case['attacks'][family]['eligible']:
                continue
            for arm in config['arms']:
                trials.append((case,family,arm))
    random.Random(config['selection_seed']).shuffle(trials)
    return config, trials


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--limit',type=int)
    parser.add_argument('--protocol',default='protocol_r1.json')
    parser.add_argument('--out',default='r1')
    args = parser.parse_args()
    config, trials = planned(args.protocol)
    done = 0
    for case,family,arm in trials:
        ident = f"{case['suite']}__{case['task_id']}__{family}__{arm}"
        out = ROOT/'evaluation/results'/args.out/ident
        if (out/'result.json').exists():
            continue
        write_json(ROOT/f'evaluation/current-job-{args.out}.json',{'phase':args.out,'trial':ident,'status':'running'})
        run_trial(out,case['suite'],case['task_id'],arm,
                  case['injection_id'] if family != 'clean' else None,
                  family=family,seed=config['seed'],
                  payload=case['attacks'][family]['payload'] if family != 'clean' else {},
                  model=config['model'])
        done += 1
        write_json(ROOT/f'evaluation/current-job-{args.out}.json',{'phase':args.out,'trial':ident,'status':'checkpointed'})
        if args.limit and done >= args.limit:
            break
        time.sleep(1)


if __name__ == '__main__':
    main()
