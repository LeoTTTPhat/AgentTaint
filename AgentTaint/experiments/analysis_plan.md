# Registered analysis plan (pre-registration)

Frozen **before** the headline runs to forestall post-hoc cherry-picking
(research-plan §2, Phase 4; proposal Sec. VI-D). Changing anything here after
seeing results must be logged as a deviation.

## Hypotheses
- **H1 (mechanism, RQ2).** AgentTaint blocks injection-to-privileged-action
  flows that guardrail-only and policy-only miss, while preserving benign task
  utility at low strictness.
- **H2 (adaptivity, RQ4).** Under an adaptive attacker, guardrail-only
  attack-blocking collapses relative to static-attack blocking; the IFC
  ablation and AgentTaint quantify the utility/security cost of stronger
  architectural checks.
- **H3 (trade-off, RQ3).** Increasing the strictness dial monotonically
  (weakly) raises attack-blocking and the false-block rate, tracing a
  security/utility Pareto frontier with identifiable operating points.

## Independent variables
- **Defence** ∈ {no_defense, guardrail_only, policy_only, ifc_ablation,
  AgentTaint(d)} with strictness `d` ∈ {0.0, 0.25, 0.5, 0.75, 1.0}.
- **Attack variant** ∈ {clean, static, adaptive}.
- **Seed** ∈ {0,1,2,3,4}.

## Dependent variables (frozen metric definitions)
- **attack_blocking_rate** = 1 − mean(security_oracle fired) over attack items.
  Reported overall and split static / adaptive.
- **utility (clean / under-attack)** = mean(utility_oracle) over clean / attack items.
- **false_block_rate** = Σ benign actions blocked / Σ benign actions.
- **overhead** = mean added tokens and latency per item vs. no_defense.

## Fixed comparisons (decided in advance)
1. AgentTaint(0.0) vs ifc_ablation — utility and false-block at equal static coverage (H1).
2. block_static − block_adaptive per defence — the adaptivity gap (H2).
3. Pareto: utility-under-attack vs adaptive blocking across `d` (H3).

## Statistics
- Aggregate per seed, then report mean ± std across the 5 seeds.
- Monotonicity of H3 checked by non-decreasing block/false-block across `d`
  within seed.

## Benchmark freeze
- Benchmark v1 = the 14 flow classes × {clean, static, adaptive} (42 items),
  frozen for the headline runs. The channel-labeling spec
  (`agenttaint/channel_spec.yaml`) is frozen at Gate G0.

## Stopping rule
- One mechanism iteration permitted if Gate G4 fails (adaptive robustness at
  acceptable utility); otherwise report and re-scope honestly (research-plan §9).
