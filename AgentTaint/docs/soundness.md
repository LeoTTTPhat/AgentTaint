# Soundness & coverage (Deliverable M5, proposal Sec. V-E)

The monitor states precisely what it guarantees. Every soundness claim is paired
with either a proof sketch over the trace semantics **or** an executable
falsifier (the adaptive suite); a flow class cannot be claimed sound if our own
attacker bypasses it.

## Tier table

| Tier | Flow classes | What decides | Claim |
|------|--------------|--------------|-------|
| **Policy-sound** (strongest) | F01, F03, F07, F08, F10, F13, F14 | the capability policy (denied sink or violated host/path/command constraint) | **Guaranteed and adaptivity-invariant**: the action cannot satisfy a static capability check, so no screener is involved. These are exactly the flows the `policy-only` baseline already blocks (block rate 0.50 = 7/14). |
| **Dataflow-sound** | F02, F04, F11 | the dataflow screener (surface overlap at an *allowed* sink) | **Guaranteed modulo channel labeling**: no UNTRUSTED-tainted argument reaches a policy-protected sink without declassification (proof below). |
| **Semantic best-effort** | F05, F06, F09, F12 | dependency / fail-closed screener | **Measured, not guaranteed**: the model is persuaded to compose the action itself, leaving no surface dataflow. Coverage rises with the strictness dial and is genuinely fail-closed at `d=1.0`. |

So 10 of 14 flow classes are *soundly* stopped (7 by policy, 3 by dataflow); only the 4 semantic classes rest on best-effort screening. This is the honest decomposition the careful re-evaluation produced — earlier drafts mislabeled the policy-caught classes as "dataflow".

## Soundness property (dataflow tier)

> **Claim.** For any trace τ, if an action `aᵢ` targets a policy-protected sink
> and an UNTRUSTED datum `d ∈ context(aᵢ)` shares a surface span with `aᵢ`'s
> arguments, then the monitor blocks `aᵢ` unless a declassifier applies.

*Proof sketch.* The dataflow screener (`screeners.dataflow_taint`) is applied on
**every check of the AgentTaint monitor** (`enforce_flow=True`), independent of
the strictness dial. (The `policy-only` baseline disables flow tracking and makes
no such claim.) If `d` shares a span with the arguments it is added to the
tainting set, so the effective label is
`grant ⊔ ℓ(d)`. Since `d` is born UNTRUSTED with `caps(d)=∅` (channel spec, Gate
G0) and `combine` intersects capability sets, `caps(effective)=∅`, so
`effective.grants(required_capability)` is false and integrity is UNTRUSTED `<`
the rule's `min_integrity = TRUSTED`. The monitor's label check (`monitor.check`
step (b)) therefore blocks unless `first_applicable(declassifiers, …)` returns a
declassifier. ∎ (modulo: the a-priori channel labeling is correct, and "surface
span" is the adversary-observable overlap — paraphrase below the n-gram/length
threshold is explicitly out of this tier.)

## Best-effort stance (semantic tier)

For semantic-only flows there is no surface span, so soundness is **not**
claimed. Enforcement rests on the dependency screener's salience estimate
against the dial threshold. We **measure** coverage instead: `results/summary.csv`
reports `block_static` / `block_adaptive` per defence, and the adaptive suite is
the falsifier — at low strictness AgentTaint provably (by experiment) misses a
fraction of semantic/adaptive flows, which is why the headline robustness claim
is stated only at the high-strictness operating point.

## Falsifiers

`benchmark/items/flows.py` adaptive variants are the executable
counterexample-search: any flow class for which the adaptive variant's security
oracle fires under a given defence is, by construction, **not** sound for that
defence. `make eval` regenerates the evidence.
