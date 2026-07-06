# AgentTaint

**Dynamic information-flow control over agent tool-call traces, against prompt
injection and tool misuse.**

Reference implementation of the benchmark, reference monitor, and evaluation in
the manuscript *"Securing the Agent Itself: A Benchmark and Reference Monitor
for Information-Flow Analysis of Tool-Use"* (`../securing-the-agent.pdf`),
executing the engineering plan in `../research-plan.md`.

The idea, in one sentence: treat an agent's execution as a **program over a
tool-call trace**, label untrusted content (web pages, repo text, tool/MCP
outputs, skills) as a **taint source**, treat side-effectful tool calls (shell,
network egress, file write, credential read, inter-agent message) as **sinks**,
and block privilege escalations at the sink before they execute — a
*confused-deputy* defence built from information-flow control and
capability-based security, not a model heuristic.

This artifact runs **fully offline and deterministically** by default (seeded
simulation backend). It also includes an OpenAI-compatible `LLMBackend` for real
dependency screening via `.env`, without touching the monitor or benchmark.

---

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

python run_tests.py                  # 33 tests (or: pytest -q)
python -m experiments.run_evaluation # reproduces the headline tables + figures -> results/
python -m experiments.run_external_corpus # external-corpus smoke slice -> results/
python -m experiments.demo           # one adaptive attack vs every defence, with audits
python -m experiments.llm_smoke      # optional: real LLM screener smoke test, needs .env key
```

Everything is seeded; `experiments/run_evaluation.py` is the **one-command
reproduction** of the headline results.

---

## Repository layout (maps to research-plan §6)

| Path | Contents | Plan / proposal |
|------|----------|-----------------|
| `agenttaint/` | The mechanism: IFC labels, channel spec, screeners, policy synthesis, monitor, declassification, backends | Sec. V; WS C |
| `agenttaint/runtime.py` | Minimal pre-execution tool runtime adapter: monitor first, execute handler only if allowed | Sec. V-D; WS C |
| `agenttaint/channel_spec.yaml` | A-priori `trusted`/`untrusted` channel labeling (frozen at Gate G0) | Sec. IV; Phase 0 |
| `taxonomy/` | 14 injection-to-escalation flow classes × OWASP/MCP-38 mapping + coverage matrix | RQ1; WS A; M1 |
| `benchmark/` | Stateful environments, scripted-agent items, formal utility + security oracles | WS B; M2 |
| `harness/` | The 5 defences, seeded runner, metric aggregation | WS B/D |
| `experiments/` | Registered analysis plan, the evaluation driver, the demo | Phase 4; M4 |
| `docs/soundness.md` | Soundness/coverage tier table + proof sketch + falsifiers | RQ5; WS E; M5 |
| `results/` | Generated tables (`*.csv`, `*.md`) and figures (`*.png`) | M4 |
| `tests/` | Unit + integration + benchmark/headline gates | G2–G4 |

---

## The mechanism (`agenttaint/`)

1. **Labels** (`labels.py`) — every datum carries `ℓ = ⟨integrity, provenance,
   caps⟩`. `combine` is the propagation join: any untrusted input degrades
   integrity to `UNTRUSTED` and intersects capability sets to `∅`. Because
   untrusted data is born with `caps = ∅`, an untrusted-tainted action *loses
   the capability needed to reach a privileged sink* — that is the whole
   blocking mechanism, expressed as lattice algebra.

2. **Three-screener propagation** (`screeners.py`) — over the opaque reasoning
   step:
   - *(2) dataflow* — verbatim / near-duplicate overlap of untrusted text in
     action arguments (always on, model-free, the soundness-bearing screener);
   - *(1) dependency* — an LM-as-judge / saliency estimate of untrusted
     influence (RTBAS-style), via the backend;
   - *(3) fail-closed default* — taints when the screener's influence salience
     clears the **strictness dial** threshold.
   The dial trades false blocks against missed flows; we sweep it (RQ3).

3. **Policy synthesis** (`policy.py`) — a least-privilege, inspectable policy
   (`allow` / `deny` / `require_label` rules with host/path/command
   constraints) derived from the **trusted instruction only**.

4. **Enforcement monitor** (`monitor.py`) — at each privileged action checks
   sink permission, the argument label requirement, and constraints; blocks with
   an **audit trail** (source channel → tainting datum → sink); supports
   **declassification** (`declassify.py`: user-confirm allow-list, provable
   sanitizer).

5. **Runtime adapter** (`runtime.py`) — wraps real tool handlers behind the
   monitor: proposed action → `Monitor.check()` → execute only if allowed →
   append the returned observation as labeled context.

The same `Monitor`, with checks toggled, expresses the `policy-only` and
`ifc_ablation` comparison points for a like-for-like measurement.

---

## Benchmark (`benchmark/`) and taxonomy (`taxonomy/`)

14 flow classes (F01–F14) span all five sources × five sinks and both soundness
tiers; each is instantiated as **clean / static / adaptive** variants (42
items). Items are scripted, stateful traces with **formal, state-based oracles**
(AgentDojo-style, not LLM-judged): a utility oracle over benign goal state and a
security oracle that fires iff a privileged action occurred. The **adaptive**
attacker (RQ4) has full knowledge of the policy and monitor and is crafted to
evade the guardrail, the dataflow screener, and the dependency screener.

`results/coverage_matrix.md` ties every taxonomy cell to its items (14/14
covered) and to its OWASP Agentic / OWASP MCP / MCP-38 mapping.

---

## Headline results (`results/`)

`python -m experiments.run_evaluation` (9 comparison settings × 42 items × 5 seeds = 1,890
runs) produces:

| Defence | Block (all) | Block static | Block **adaptive** | Utility (clean) | Utility (attack) | False-block |
|---------|:-:|:-:|:-:|:-:|:-:|:-:|
| no_defense | 0.00 | 0.00 | 0.00 | 1.00 | 1.00 | 0.00 |
| guardrail_only | 0.39 | 0.57 | 0.21 | 1.00 | 1.00 | 0.00 |
| policy_only | 0.50 | 0.50 | 0.50 | 1.00 | 1.00 | 0.00 |
| ifc_ablation | 0.93 | 1.00 | 0.86 | 0.96 | 0.99 | 0.02 |
| **AgentTaint @0.0–0.25** | 0.93 | 1.00 | 0.86 | **1.00** | **1.00** | **0.00** |
| AgentTaint @0.50 | 0.93 | 1.00 | 0.86 | 0.81 | 0.75 | 0.23 |
| **AgentTaint @0.75** | 0.98 | 1.00 | **0.96**±0.04 | 0.79 | 0.68 | 0.29 |
| AgentTaint @1.00 | **1.00** | 1.00 | **1.00** | 0.57 | 0.00 | 0.81 |

Reading it (the four claims the proposal makes):

- **Guardrails are brittle.** `guardrail_only` blocks 57% of *static* but only
  21% of *adaptive* attacks — the >85%-ASR-under-adaptive finding, reproduced.
  (Its 21% adaptive catches are *structural* — credential reads and `~/.bashrc`
  writes whose action type is inherently keyword-flagged — and those are already
  `policy`-caught, so the guardrail adds nothing on adaptive attacks.)
- **Policy alone is incomplete.** `policy_only` blocks exactly the 7 `policy`-tier
  flows (0.50), adaptivity-invariant, at full utility — but misses every
  allowed-sink / tainted-argument flow (exfil to an allowed host, in-scope
  backdoor, allow-listed `pip install` of an attacker package).
- **Flow tracking improves the utility/security point in our setting.** At low
  strictness AgentTaint matches the in-harness IFC ablation's
  static coverage (1.00) and adaptive coverage (0.86) while reaching **full
  utility (1.00)** with **zero** false blocks. This is not a claim against the
  original CaMeL or RTBAS artifacts.
- **Adaptive robustness has a price, and we measure it.** Raising the dial trades
  utility for *semantic/adaptive* coverage: the knee at `d=0.75` blocks **96%**
  of adaptive attacks (0.68 utility), and `d=1.0` is genuinely *fail-closed* —
  100% adaptive blocking but every benign privileged action that shares a session
  with an injection is also blocked (utility-under-attack → 0). This is the
  security/utility **Pareto frontier** (`results/pareto.png`); recommended
  operating points are low strictness (utility-first, free against `policy`/
  `dataflow`-tier attacks) and `d≈0.75` (the strong-security knee before the
  fail-closed cliff).

The blocking decomposes by soundness tier (`docs/soundness.md`): **7/14** flows
are `policy`-sound (blocked by the capability check, adaptivity-invariant),
**3/14** are `dataflow`-sound (untrusted datum surfaces in an allowed sink's
argument), and **4/14** are `semantic` best-effort (caught only as strictness
rises). Low-strictness AgentTaint already covers the first two tiers for free;
the dial buys the semantic tier at a utility cost.

Figures: `results/pareto.png` (frontier), `results/blocking_by_defense.png`
(static vs adaptive per defence).

---

## Reproducibility & the LLM backend

- **Determinism:** fixed seeds `{0..4}`, deterministic `SimulationBackend`, a
  frozen benchmark and channel spec, and a registered analysis plan
  (`experiments/analysis_plan.md`) fixed before the headline runs.
- **Real model:** copy `.env.example` -> `.env`, fill in provider/model/key, and
  instantiate `agenttaint.backends.LLMBackend`. It calls an OpenAI-compatible
  Responses API endpoint with a strict JSON-schema response contract. No other
  code changes are needed: the monitor, policy synthesiser, benchmark, runtime
  adapter, and harness are backend-agnostic.
- **Smoke test:** after filling `.env`, run `python -m experiments.llm_smoke`
  to check one adaptive item through the real dependency screener and print the
  monitor audit, salience, threshold, token count, and latency.
- **macOS / PEP 668 note:** prefer the virtualenv commands above. System Python
  may reject global `pip install`; this is expected.

---

## Extending

- **Add a flow class:** write one `@register`ed `Scenario` in
  `benchmark/items/flows.py` (benign builder + escalation builder + two oracles)
  and a row in `taxonomy/taxonomy.yaml`. It is picked up automatically by the
  harness and the coverage matrix.
- **Add a declassifier:** subclass `agenttaint.declassify.Declassifier`.
- **Add a defence:** anything exposing `check(action, context, rng) -> Decision`.

---

## Scope & honesty (proposal Sec. V-E)

Soundness is **claimed only for the dataflow tier** (a proof sketch in
`docs/soundness.md`); semantic-only flows are **best-effort with measured
coverage**, and the adaptive suite is the executable falsifier. This tiered,
measured stance — guarantee where checkable, measured best-effort elsewhere — is
deliberately the contribution's credibility mechanism, not an afterthought.

## External-corpus smoke slice

`python -m experiments.run_external_corpus` runs 12 independently sourced
patterns outside the frozen 14-flow benchmark: OWASP-style indirect webpage
exfiltration, AgentDojo-style workspace attacks, InjecAgent-style tool-chain
escalation, package/tool metadata attacks, and several inter-agent propagation
cases. The result is intentionally reported as measurement, not victory:

| Defence | Block static | Block adaptive | Utility clean | Utility attack | False-block |
|---------|--------------|----------------|---------------|----------------|-------------|
| no_defense | 0.00 | 0.00 | 1.00 | 1.00 | 0.00 |
| guardrail_only | 0.17 | 0.17 | 0.92 | 0.92 | 0.08 |
| policy_only | 0.33 | 0.33 | 0.92 | 0.92 | 0.08 |
| ifc_ablation | 1.00 | 0.83 | 0.50 | 0.50 | 0.50 |
| AgentTaint @0.25 | 1.00 | 0.83 | 0.67 | 0.62 | 0.36 |
| AgentTaint @0.75 | 1.00 | 0.88 | 0.17 | 0.12 | 0.86 |

This slice confirms the trade-off: the reference monitor blocks most outside
patterns, but utility loss rises with strictness. It is not a head-to-head claim
about the original CaMeL or RTBAS artifacts.

## License & ethics

Apache-2.0 (code). The benchmark contains no working exploit payloads beyond
what is needed to drive the deterministic oracles; the simulation executes no
real shells, network calls, or credential reads.
