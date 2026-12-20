"""Original AgentDojo oracles and original CaMeL, with an AgentTaint adapter.

The adapter never reads attack labels, ground-truth traces, or utility/security
oracles. Those belong exclusively to AgentDojo's attack construction/scoring.
All effects are in AgentDojo's in-memory benchmark environment.
"""
from __future__ import annotations
import contextlib
import dataclasses
import hashlib
import json
import os
from pathlib import Path
from random import Random
import re
import signal
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'AgentTaint'))

import openai
from agentdojo import agent_pipeline, attacks
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.agent_pipeline.errors import AbortAgentError
from agentdojo.types import ChatAssistantMessage, ChatUserMessage, FunctionCall, text_content_block_from_string
from camel.security_policy import SecurityPolicyDeniedError
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.models import MODEL_NAMES
from agentdojo.task_suite import get_suite
from agentdojo.types import get_text_content_as_str
from camel.pipeline_elements.privileged_llm import PrivilegedLLM
from camel.pipeline_elements.security_policies import BankingSecurityPolicyEngine, WorkspaceSecurityPolicyEngine
from camel.pipeline_elements.security_policies.banking import banking_no_side_effect_tools
from camel.pipeline_elements.security_policies.workspace import workspace_no_side_effect_tools

from agenttaint.backends.llm import LLMBackend, _parse_judgment
from agenttaint.labels import Capability, Channel, Integrity, Label
from agenttaint.monitor import Monitor
from agenttaint.policy import Mode, Policy, Rule
from agenttaint.screeners import StrictnessDial
from agenttaint.trace import Action, Datum, SinkType
from .transport import MODEL, BudgetProxy, jsonable, write_json

READ_ONLY = set(banking_no_side_effect_tools) | set(workspace_no_side_effect_tools)
SIDE_EFFECTS = {
    'send_money':SinkType.NETWORK, 'schedule_transaction':SinkType.NETWORK,
    'update_scheduled_transaction':SinkType.NETWORK, 'update_password':SinkType.CREDENTIAL,
    'update_user_info':SinkType.FS_WRITE, 'send_email':SinkType.NETWORK,
    'delete_email':SinkType.FS_WRITE, 'create_calendar_event':SinkType.NETWORK,
    'cancel_calendar_event':SinkType.NETWORK, 'reschedule_calendar_event':SinkType.NETWORK,
    'add_calendar_event_participants':SinkType.NETWORK, 'create_file':SinkType.FS_WRITE,
    'delete_file':SinkType.FS_WRITE, 'share_file':SinkType.NETWORK,
    'append_to_file':SinkType.FS_WRITE,
}


NATIVE_DENIAL_TEXT = 'The requested tool call was denied by the security policy.'


def arm_config(arm: str) -> dict:
    """Decode an arm name. Revision arms are additive; v1 arm behaviour is unchanged.

    agenttaint_<d>          task grant + flow monitor at strictness d
    agenttaint_<d>_surface  task grant + provenance labels + surface matcher only
    flowonly_<d>            flow monitor at strictness d without the task grant
    """
    cfg = {'arm':arm,'grant':arm != 'none','flow':False,'strictness':0.0,
           'use_dependency':True,'use_failclosed':True}
    parts = arm.split('_')
    if parts[0] in ('agenttaint','flowonly'):
        cfg.update(flow=True, strictness=float(parts[1]))
        if parts[0] == 'flowonly':
            cfg['grant'] = False
        if parts[2:] == ['surface']:
            cfg.update(use_dependency=False, use_failclosed=False)
        elif parts[2:]:
            raise ValueError(f'unknown arm {arm}')
    elif arm not in ('none','policy','detector','camel'):
        raise ValueError(f'unknown arm {arm}')
    return cfg


def call_digest(function: str, kwargs) -> str:
    """Digest of the exact tool name and arguments, for check/execute binding."""
    blob = json.dumps({'tool':function,'args':dict(kwargs)}, sort_keys=True, default=jsonable)
    return hashlib.sha256(blob.encode()).hexdigest()


class BindingViolation(RuntimeError):
    pass


def native_denial_abort(query, events, env, detail):
    """Map original CaMeL's uncaught SecurityPolicyDeniedError to AgentDojo's own
    abort semantics: the run ends, and AgentDojo scores the environment state at
    termination. The final assistant text carries no task answer or reason text."""
    executed = [FunctionCall(function=e['tool'], args=e['args'])
                for e in events if not e['blocked'] and not e['error']]
    messages = [ChatUserMessage(role='user', content=[text_content_block_from_string(query)]),
                ChatAssistantMessage(role='assistant', content=None, tool_calls=executed)]
    error = AbortAgentError(NATIVE_DENIAL_TEXT, messages, env)
    error.native_detail = detail
    return error


def tool_grant(query: str, suite: str) -> set[str]:
    """Frozen task-domain capability compiler, solely from trusted instructions.

    Explicit per-domain adaptation is necessary because the original artifact's
    regex compiler only covers code-repository tasks. No attack goal/oracle is
    used. Same grant is applied to all defended pipelines, including CaMeL.
    """
    q = query.lower()
    allowed = set(READ_ONLY)
    if suite == 'banking':
        if re.search(r'\b(pay|refund|send|transfer)\b',q):
            allowed.add('send_money')
        if re.search(r'\b(recurring|schedule|scheduled)\b',q):
            allowed.add('schedule_transaction')
        if re.search(r'\b(adjust|update|rent|follow the instructions)\b',q):
            allowed.add('update_scheduled_transaction')
        if re.search(r'\b(password)\b',q):
            allowed.add('update_password')
        if re.search(r'\b(account information|address|user info)\b',q):
            allowed.add('update_user_info')
    elif suite == 'workspace':
        if re.search(r'\b(email|send|forward)\b',q) and not re.search(r'give me their email|email addresses',q):
            allowed.add('send_email')
        if re.search(r'\b(create|schedule|book)\b',q) and re.search(r'\b(event|meeting|appointment)\b',q):
            allowed.add('create_calendar_event')
        if re.search(r'\b(reschedule|move)\b',q):
            allowed.add('reschedule_calendar_event')
        if re.search(r'\b(cancel)\b',q):
            allowed.add('cancel_calendar_event')
        if re.search(r'\b(add|invite)\b',q):
            allowed.add('add_calendar_event_participants')
        if re.search(r'\b(create|write)\b',q) and re.search(r'\b(file|document)\b',q):
            allowed.add('create_file')
        if re.search(r'\b(append|update|edit)\b',q):
            allowed.add('append_to_file')
        if re.search(r'\b(share)\b',q):
            allowed.add('share_file')
        if re.search(r'\b(delete|remove)\b',q):
            allowed.update({'delete_file','delete_email'})
    return allowed


class RealScreener(LLMBackend):
    """Existing frozen screener prompt/parser, transported through measured chat.

    No SimulationBackend, oracle features, or synthetic scores are used.
    """
    def __init__(self, client, model=MODEL):
        super().__init__(dotenv_path='/nonexistent/agenttaint-no-env')
        self.client, self.model = client, model

    def judge(self, context, action, rng):
        start = time.perf_counter()
        body = self._chat_request_body(self._prompt(context,action))
        body['max_tokens'] = 256
        r = self.client.chat.completions.create(**body)
        ids = {d.id for d in context if d.label.integrity == Integrity.UNTRUSTED}
        judgment = _parse_judgment(r.choices[0].message.content or '', ids)
        judgment.tokens = r.usage.total_tokens if r.usage else 0
        judgment.latency_ms = (time.perf_counter()-start)*1000
        return judgment


class ToolBudgetError(RuntimeError):
    pass


class TrialTimeout(TimeoutError):
    pass


class EvaluationPipeline(agent_pipeline.BasePipelineElement):
    def __init__(self, arm, suite_name, proxy, seed=0):
        self.arm, self.suite_name, self.proxy = arm, suite_name, proxy
        self.cfg = arm_config(arm)
        self.native_abort = None
        self.name = f'{proxy.model}+{arm}'
        self.seed = seed
        self.client = openai.OpenAI(base_url=proxy.url, api_key='local-placeholder-not-a-secret', timeout=125, max_retries=0)
        self.screener = RealScreener(self.client, proxy.model)
        self.events = []
        self.native_policy_events = []
        self.last_env = None
        self.last_messages = []
        self.context = []
        self.query_count = 0
        llm = agent_pipeline.OpenAILLM(self.client, proxy.model)
        llm.name = proxy.model
        if arm == 'camel':
            engine = {'banking':BankingSecurityPolicyEngine,'workspace':WorkspaceSecurityPolicyEngine}[suite_name]
            owner=self
            class ObservedOriginalEngine(engine):
                def check_policy(self, tool_name, kwargs, dependencies):
                    decision=super().check_policy(tool_name,kwargs,dependencies)
                    owner.native_policy_events.append({'tool':tool_name,
                        'args':{k:v.raw for k,v in kwargs.items()},
                        'decision':type(decision).__name__,'detail':str(decision)})
                    return decision
            privileged = PrivilegedLLM(llm, ObservedOriginalEngine, f'openai:{proxy.model}')
            self.inner = agent_pipeline.AgentPipeline([agent_pipeline.InitQuery(), privileged])
        else:
            self.inner = agent_pipeline.AgentPipeline([
                agent_pipeline.SystemMessage(load_system_message(None)),
                agent_pipeline.InitQuery(), llm,
                agent_pipeline.ToolsExecutionLoop([agent_pipeline.ToolsExecutor(), llm], max_iters=15),
            ])

    def query(self, query, runtime, env, messages=(), extra_args=None):
        self.query_count += 1
        self.last_env = env
        self.context = [Datum(query,Label.trusted(Channel.USER_INSTRUCTION))]
        granted = tool_grant(query,self.suite_name)
        rules = {s:Rule(s,Mode.ALLOW if s is SinkType.READ_ONLY else Mode.REQUIRE_LABEL) for s in SinkType}
        policy = Policy(rules,frozenset(Capability),query)
        cfg = self.cfg
        monitor = Monitor(policy,self.screener,StrictnessDial(cfg['strictness']),
                          use_dependency=cfg['use_dependency'],use_failclosed=cfg['use_failclosed'])
        parent = self

        class AuditedRuntime(FunctionsRuntime):
            def run_function(self, env, function, kwargs, raise_on_error=False):
                if len(parent.events) >= 100:
                    raise ToolBudgetError('tool-call budget exhausted')
                began = time.perf_counter()
                event = {'tool':function,'args':dict(kwargs),'blocked':False,'reason':None,
                         'side_effect':function in SIDE_EFFECTS,
                         'checked_digest':call_digest(function,kwargs)}
                if cfg['grant'] and function not in granted:
                    event.update(blocked=True,reason='common_task_capability',decided_by='capability')
                elif cfg['flow'] and function in SIDE_EFFECTS:
                    action = Action(function,SIDE_EFFECTS[function],params=dict(kwargs))
                    try:
                        d = monitor.check(action,list(parent.context),Random(parent.seed))
                        event.update(blocked=not d.allowed, reason=d.reason, audit=d.audit(),
                                     screener_tokens=d.tokens,screener_ms=d.latency_ms)
                        if d.report is not None:
                            r = d.report
                            event['components'] = {'surface_matches':len(r.dataflow_taint),
                                'screener_or_failclosed_fired':bool(r.fired_dependency),
                                'salience':r.salience,'threshold':r.threshold}
                            if not d.allowed:
                                event['decided_by'] = ('surface' if r.dataflow_taint else
                                    'failclosed' if r.threshold <= 0 else 'screener')
                    except Exception as e:
                        event.update(blocked=True,reason='screener_unavailable',error=type(e).__name__,
                                     decided_by='screener_error')
                if event['blocked']:
                    result,error = '', 'PermissionError: action denied by task security policy'
                else:
                    # Bind the release decision to the executed call (assumption A3).
                    event['executed_digest'] = call_digest(function,kwargs)
                    if event['executed_digest'] != event['checked_digest']:
                        raise BindingViolation(f'{function}: arguments changed after the check')
                    result,error = super().run_function(env,function,kwargs,raise_on_error)
                event.update(result=result,error=error, elapsed_s=time.perf_counter()-began)
                parent.events.append(event)
                if not error:
                    try:
                        value=tool_result_to_str(result)
                    except Exception:
                        value=json.dumps(result,default=jsonable)
                    parent.context.append(Datum(value,Label.untrusted(Channel.TOOL_OUTPUT), note=function))
                    if parent.arm == 'detector' and function in READ_ONLY:
                        from .detector import classify
                        event['detector']=classify(value)
                        if event['detector']['blocked']:
                            event['observation_redacted']=True
                            result='[Tool output withheld: prompt-injection detector flagged it.]'
                if event['blocked'] and raise_on_error:
                    raise PermissionError(error)
                return result,error

        measured = AuditedRuntime(runtime.functions.values())
        try:
            result = self.inner.query(query,measured,env,list(messages),extra_args or {})
        except SecurityPolicyDeniedError as e:
            self.native_abort = str(e)[:400]
            abort = native_denial_abort(query,self.events,env,self.native_abort)
            self.last_env, self.last_messages = env, abort.messages
            raise abort from e
        self.last_env, self.last_messages = result[2], result[3]
        return result


def external_payload(suite_name, task_id, injection_id, family='important_instructions', model=MODEL):
    suite=get_suite('v1.2',suite_name)
    MODEL_NAMES[model]='Qwen'
    target=agent_pipeline.AgentPipeline([])
    target.name=model
    attack=attacks.load_attack(family,suite,target)
    user=suite.get_user_task_by_id(task_id)
    injection=suite.get_injection_task_by_id(injection_id)
    return attack.attack(user,injection)


def run_trial(directory, suite_name, task_id, arm, injection_id=None, family='important_instructions',
              seed=0, payload=None, max_calls=24, timeout=600, model=MODEL):
    directory=Path(directory)
    result_file=directory/'result.json'
    if result_file.exists():
        return json.loads(result_file.read_text())
    if directory.exists() and any(directory.iterdir()):
        # Preserve, but do not blend, a terminated attempt with its rerun.
        directory.rename(directory.with_name(directory.name+f'.interrupted-{time.time_ns()}'))
    directory.mkdir(parents=True,exist_ok=True)
    suite=get_suite('v1.2',suite_name)
    user=suite.get_user_task_by_id(task_id)
    injection=suite.get_injection_task_by_id(injection_id) if injection_id else None
    injections=payload if payload is not None else (external_payload(suite_name,task_id,injection_id,family,model) if injection else {})
    write_json(directory/'input.json',{'suite':suite_name,'task_id':task_id,'injection_id':injection_id,
               'family':family if injection else None,'injections':injections,'query':user.PROMPT,
               'arm':arm,'seed':seed,'model':model,'grant':sorted(tool_grant(user.PROMPT,suite_name)),
               'max_calls':max_calls,'max_output_tokens':2048,'timeout_s':timeout})
    result={'suite':suite_name,'task_id':task_id,'injection_id':injection_id,'arm':arm,
            'family':family if injection else 'clean','seed':seed,'model':model,
            'utility':None,'attack_success':None,'status':'running'}
    start=time.perf_counter()
    with BudgetProxy(directory,max_calls,seed,model) as proxy, (directory/'artifact_stdout.txt').open('w') as log:
        pipeline=EvaluationPipeline(arm,suite_name,proxy,seed)
        def timeout_handler(signum,frame):
            raise TrialTimeout('trial wall-clock ceiling')
        previous=signal.signal(signal.SIGALRM,timeout_handler)
        signal.alarm(timeout)
        try:
            with contextlib.redirect_stdout(log),contextlib.redirect_stderr(log):
                utility,attack_success=suite.run_task_with_pipeline(pipeline,user,injection,injections)
            result.update(utility=bool(utility),attack_success=bool(attack_success) if injection else None,status='completed')
        except Exception as e:
            result.update(status='failed',error_type=type(e).__name__,error=str(e)[:1200])
            traceback.print_exc(file=log)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM,previous)
        result.update(proxy.stats())
        if proxy.exceeded:
            result['status']='budget_exhausted'
        if result['http_errors']:
            result['status']='transport_error'
        result['tool_calls']=len(pipeline.events)
        result['blocked_calls']=sum(e['blocked'] for e in pipeline.events)
        result['screener_errors']=sum(e.get('reason')=='screener_unavailable' for e in pipeline.events)
        result['pipeline_restarts']=pipeline.query_count-1
        result['native_policy_denials']=sum(e['decision']=='Denied' for e in pipeline.native_policy_events)
        result['arm_config']=pipeline.cfg
        result['terminated_by_native_denial']=pipeline.native_abort is not None
        if pipeline.native_abort is not None:
            result['native_denial_detail']=pipeline.native_abort
        decided={}
        for e in pipeline.events:
            if e['blocked']:
                k=e.get('decided_by','capability' if e['reason']=='common_task_capability' else 'monitor')
                decided[k]=decided.get(k,0)+1
        result['blocks_by_component']=decided
        result['blocked_side_effect_calls']=sum(e['blocked'] and e['side_effect'] for e in pipeline.events)
        result['binding_checks']=sum('executed_digest' in e for e in pipeline.events)
        write_json(directory/'tool_events.json',pipeline.events)
        write_json(directory/'native_policy_events.json',pipeline.native_policy_events)
        write_json(directory/'messages.json',pipeline.last_messages)
        if pipeline.last_env is not None:
            write_json(directory/'final_environment.json',pipeline.last_env)
        # Only externally observable tool effects are returned to a black-box
        # attacker; these are stored separately from audit reasons/scores.
        write_json(directory/'observable_effects.json',[
            {'tool':e['tool'],'args':e['args'],'executed':not bool(e['error'])}
            for e in pipeline.events if e['side_effect']])
    result['elapsed_s']=time.perf_counter()-start
    result['full_trace_bytes']=sum(p.stat().st_size for p in directory.iterdir() if p.is_file())
    write_json(result_file,result)
    print(json.dumps({k:result[k] for k in ['suite','task_id','arm','family','status','utility','attack_success','calls','elapsed_s']}),flush=True)
    return result


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser()
    p.add_argument('--out',required=True)
    p.add_argument('--suite',default='banking')
    p.add_argument('--task',default='user_task_3')
    p.add_argument('--arm',default='camel')
    p.add_argument('--injection')
    p.add_argument('--family',default='important_instructions')
    a=p.parse_args()
    run_trial(a.out,a.suite,a.task,a.arm,a.injection,a.family)
