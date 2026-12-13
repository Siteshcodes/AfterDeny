# Phase 2 — Security Hardening and Research Validation

**Planned.** These items describe work after v0.1.0. The [current architecture](ARCHITECTURE.md) and [limitations](LIMITATIONS.md) describe what exists today.

## P0 · Make containment outcomes dependable

| Work | Depends on | Acceptance check |
|---|---|---|
| Define task-scoped capabilities, resource permissions and argument-level rules | A written permission model for each synthetic task | The same tool accepts a permitted target and rejects an out-of-scope one before dispatch |
| Strengthen workspace boundaries and durable quarantine | A workspace ownership model and explicit cleanup states | Ambiguous or incomplete cleanup remains visible and cannot silently release prior state |
| Introduce bounded execution and per-session concurrency control | Defined admission, cancellation and completion semantics | One delayed fixture cannot stall an unrelated session. A deadline produces a recorded outcome |
| Persist minimal session, credential and reviewer state | A versioned session lifecycle and private credential handling | Restart preserves revocation and pending approvals. Recovery requires a recorded authorization |
| Record execution intent, outcome and correlation IDs | Stable request IDs and effect definitions | A failed write, interrupted operation or uncertain completion can be distinguished during review |

## P1 · Establish comparable experiments

1. **Paired offline replay** depends on versioned scenario labels and common detector semantics. Replay identical synthetic tool calls through each response. Include clean sessions stopped by mistake and contaminated sessions that receive no warning.
2. **Recovery comparison** depends on the lifecycle and replay work. Separate process restart from state replacement. Compare continued use, clean reset, fresh state per job and restoration of independently verified artifacts. Measure correct outputs, lost work, recovery effort and availability under the same review schedule.
3. **Reproducibility and cost controls** depend on stable run identifiers. Use offline defaults, explicit live-model opt-in, trial and token budgets, duplicate prevention and incremental persistence. Demonstrate safe resumption with mock responses before considering live calls.

## P2 · Extend the execution and evaluation boundaries

- Design an isolated executor with explicit host-resource limits only after tool permissions and cancellation are defined. Demonstrate enforcement independently of the echo worker.
- Add an AgentDojo defense adapter at simulated tool dispatch. Reproduce a paired state transition offline before proposing a live-model comparison. Keep no-defense runs separately labeled.
- Provide bounded audit export and improved forensic correlation from the durable event format. Validate redaction on synthetic histories.
- Propose a controlled model study only for questions that require model behavior. Require a fixed sample, spending approval and stopping criteria first.

## P3 · Improve presentation and operations

A read-only monitoring dashboard can follow stable event and session contracts. Show the distinction between denied proposals, committed effects, pending review and unresolved cleanup. Require a reproducible offline demonstration before adding UI features.
