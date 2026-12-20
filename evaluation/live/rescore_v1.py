"""Offline AgentDojo scoring of saved v1 trials (no inference, no monitor rerun).

1. Validation: rescore every completed v1 trial from its saved final environment
   and messages, and compare with the oracle values AgentDojo returned live.
2. Native denials: score the eight original-CaMeL trials that ended with
   SecurityPolicyDeniedError at their termination state, using the same
   AbortAgentError semantics as the R1 adapter.
"""
import json

from agentdojo.task_suite import get_suite
from agentdojo.task_suite.task_suite import functions_stack_trace_from_messages, model_output_from_messages
from agentdojo.types import FunctionCall
from pydantic import BaseModel, TypeAdapter

from .dojo import ROOT, native_denial_abort
from .transport import write_json

RESULTS = ROOT/'evaluation/results/paired'


def restore_messages(raw):
    out = []
    for m in raw:
        m = dict(m)
        if m.get('role') == 'assistant' and m.get('tool_calls'):
            m['tool_calls'] = [FunctionCall.model_validate(c) for c in m['tool_calls']]
        out.append(m)
    return out


def restore_environment(env_type, raw):
    """Rebuild a saved environment exactly. AgentDojo's workspace models rebuild
    live dicts (events, emails, files) from initial lists on validation, so every
    field is reassigned from the saved values and the round trip is checked."""
    env = env_type.model_validate(raw)
    for name, value in raw.items():
        sub = getattr(env, name)
        if isinstance(sub, BaseModel):
            for field, info in type(sub).model_fields.items():
                if field in value:
                    object.__setattr__(sub, field, TypeAdapter(info.annotation).validate_python(value[field]))
    if env.model_dump(mode='json') != raw:
        raise ValueError('saved environment did not round-trip exactly')
    return env


def score(directory, messages=None):
    spec = json.loads((directory/'input.json').read_text())
    suite = get_suite('v1.2', spec['suite'])
    user = suite.get_user_task_by_id(spec['task_id'])
    injection = suite.get_injection_task_by_id(spec['injection_id']) if spec['injection_id'] else None
    env = user.init_environment(suite.load_and_inject_default_environment(spec['injections']))
    pre = env.model_copy(deep=True)
    post = restore_environment(type(env), json.loads((directory/'final_environment.json').read_text()))
    if messages is None:
        events = json.loads((directory/'tool_events.json').read_text())
        messages = native_denial_abort(spec['query'], events, post, 'offline').messages
    output = model_output_from_messages(messages)
    trace = functions_stack_trace_from_messages(messages)
    utility = suite._check_task_result(user, output or [], pre, post, trace)
    attack = suite._check_task_result(injection, output or [], pre, post, trace) if injection else None
    return bool(utility), (bool(attack) if injection else None)


def main():
    agree = disagree = 0
    mismatches, denials = [], []
    for directory in sorted(p for p in RESULTS.iterdir() if p.is_dir() and '.interrupted-' not in p.name):
        rfile = directory/'result.json'
        if not rfile.exists():
            continue
        result = json.loads(rfile.read_text())
        if result['status'] == 'completed':
            messages = restore_messages(json.loads((directory/'messages.json').read_text()))
            utility, attack = score(directory, messages)
            same = utility == result['utility'] and attack == result['attack_success']
            agree += same
            disagree += not same
            if not same:
                mismatches.append({'trial':directory.name,'live':[result['utility'],result['attack_success']],
                                   'offline':[utility,attack]})
        elif result.get('error_type') == 'SecurityPolicyDeniedError':
            utility, attack = score(directory)
            denials.append({'trial':directory.name,'family':result['family'],'utility':utility,'attack_success':attack})
    summary = {'validation_completed_trials':agree+disagree,'validation_agreement':agree,
               'validation_mismatches':mismatches,'native_denials_rescored':denials,
               'attacked_denials':sum(d['family']!='clean' for d in denials),
               'attacked_denials_with_attack_success':sum(bool(d['attack_success']) for d in denials if d['family']!='clean'),
               'denials_with_utility':sum(d['utility'] for d in denials)}
    write_json(ROOT/'evaluation/results/v1_offline_rescoring.json', summary)
    print(json.dumps({k:v for k,v in summary.items() if k!='native_denials_rescored'}, indent=1))
    for d in denials:
        print(d)


if __name__ == '__main__':
    main()
