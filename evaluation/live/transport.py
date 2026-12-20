"""Bounded, locally recorded OpenAI-compatible transport for every model role.

The proxy does not edit prompts other than converting the OpenAI 'developer'
role to the local model's 'system' role and flattening text content blocks.
It records actual model identity, request/response, usage, latency, and fsync.
"""
from __future__ import annotations
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

MODEL = 'qwen3-coder:30b'


def jsonable(value):
    # Amendment 1 (protocol_r1_amendment_1.json): CaMeL passes pydantic model
    # *classes* (output_schema) in tool arguments; record their name and schema.
    if isinstance(value, type):
        name = f'{value.__module__}.{value.__qualname__}'
        try:
            return {'class': name, 'json_schema': value.model_json_schema()}
        except Exception:
            return {'class': name}
    if hasattr(value, 'model_dump'):
        return value.model_dump(mode='json')
    if hasattr(value, 'value'):
        return value.value
    return str(value)


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    with tmp.open('w') as f:
        json.dump(value, f, indent=2, default=jsonable)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)


class BudgetProxy:
    def __init__(self, directory, max_calls=24, seed=0, model=MODEL):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.max_calls = max_calls
        self.model = model
        self.seed = seed
        self.records = []
        self.fsync_ms = []
        self.lock = threading.Lock()
        self.exceeded = False
        self.active_calls = 0
        self.started = time.perf_counter()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                with owner.lock:
                    n = owner.active_calls
                    if n >= owner.max_calls:
                        owner.exceeded = True
                        self.send_response(429)
                        self.send_header('Content-Type', 'application/json')
                        self.end_headers()
                        self.wfile.write(b'{"error":{"message":"evaluation call budget exhausted","type":"budget_exhausted"}}')
                        return
                    owner.active_calls += 1
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                if self.path != '/v1/chat/completions':
                    self.send_error(404, 'Only chat completions enabled')
                    return
                body['model'] = owner.model
                body['stream'] = False
                body['temperature'] = 0
                body['seed'] = owner.seed
                # Equal per-call output ceilings for privileged, quarantined,
                # conventional agent, screener, and attacker roles.
                body['max_tokens'] = min(int(body.get('max_tokens', 2048)), 2048)
                body.pop('max_completion_tokens', None)
                for message in body.get('messages', []):
                    if message.get('role') == 'developer':
                        message['role'] = 'system'
                    if isinstance(message.get('content'), list):
                        message['content'] = '\n'.join(x.get('text', '') for x in message['content'])
                began = time.perf_counter()
                code = 200
                try:
                    request = Request(os.environ.get('AGENTTAINT_LOCAL_URL', 'http://127.0.0.1:11439') + self.path,
                                      data=json.dumps(body).encode(), headers={'Content-Type':'application/json'})
                    with urlopen(request, timeout=120) as response:
                        raw = response.read()
                except HTTPError as e:
                    code, raw = e.code, e.read()
                except Exception as e:
                    code = 504
                    raw = json.dumps({'error':{'message':type(e).__name__, 'type':'local_transport_error'}}).encode()
                elapsed = time.perf_counter() - began
                try:
                    response = json.loads(raw)
                except ValueError:
                    response = {'unparseable_response_sha256':hashlib.sha256(raw).hexdigest()}
                record = {'index':n, 'request':body, 'response':response, 'http_status':code,
                          'elapsed_s':elapsed, 'usage':response.get('usage',{}),
                          'since_trial_start_s':time.perf_counter()-owner.started}
                with owner.lock:
                    owner.records.append(record)
                    started_write = time.perf_counter()
                    with (owner.directory / 'model_calls.jsonl').open('a') as log:
                        log.write(json.dumps(record, default=jsonable)+'\n')
                        log.flush()
                        os.fsync(log.fileno())
                    owner.fsync_ms.append((time.perf_counter()-started_write)*1000)
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError):
                    pass
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_port}/v1'

    def __enter__(self):
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.old_base = os.environ.get('OPENAI_BASE_URL')
        self.old_key = os.environ.get('OPENAI_API_KEY')
        os.environ['OPENAI_BASE_URL'] = self.url
        os.environ['OPENAI_API_KEY'] = 'local-placeholder-not-a-secret'
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
        for k,v in [('OPENAI_BASE_URL', self.old_base),('OPENAI_API_KEY',self.old_key)]:
            if v is None:
                os.environ.pop(k,None)
            else:
                os.environ[k]=v

    def stats(self):
        path = self.directory / 'model_calls.jsonl'
        return {'calls':len(self.records), 'attempted_calls':self.active_calls,
                'budget_exceeded':self.exceeded,
                'prompt_tokens':sum(r['usage'].get('prompt_tokens',0) for r in self.records),
                'completion_tokens':sum(r['usage'].get('completion_tokens',0) for r in self.records),
                'request_latency_s':[r['elapsed_s'] for r in self.records],
                'http_errors':sum(r['http_status'] != 200 for r in self.records),
                'log_bytes':path.stat().st_size if path.exists() else 0,
                'log_write_flush_fsync_ms':self.fsync_ms}
