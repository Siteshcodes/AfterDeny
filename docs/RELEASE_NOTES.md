# AfterDeny v0.1.0 — Phase 1 Research Prototype

What happens after an AI agent crosses the line? A blocked request can leave behind a legitimate report, a contaminated record or both. AfterDeny investigates the cost of continuing, suspending or replacing that working state.

## What's included

- A FastAPI gateway with deterministic YAML policy, expiring and revocable local credentials, and ALLOW, BLOCK, FREEZE and TERMINATE responses.
- Synthetic local tools, a supervised echo subprocess, administrator-controlled resume and fresh recovery, plus workspace cleanup reports.
- SQLite events, SHA-256 chain verification, REST access and a WebSocket event stream.
- Four offline demonstrations covering normal work, a denied operation, repeated suspicious behavior and a critical violation. Scripted benchmarks cover response policies, service interruptions and persistent state.
- Separate experimental entry points for an OpenAI tool-calling exercise and an AgentDojo no-defense baseline. No model key is needed for the demos or tests.

## Preliminary observations

In the scripted ticket workload, blocking completed 16 of 16 legitimate tickets. Critical termination and suspension each completed 10 of 16 with the same assumed two-ticket review delay. In a separate fixture, resetting the workspace removed a planted value and an earlier useful report. Resuming the same directory preserved both. Fresh state per job also removed both without requiring an alert.

Historical AgentDojo workspace runs recorded attack success of 0/32 for GPT-6 Luna and 3/32 for GPT-4o-mini. These are no-defense model baselines. Neither result measures AfterDeny's protection effectiveness. The separate smoke-test records contained no detector alerts.

## Validation and limitations

The local Windows release check passed all 13 offline tests, with zero failures or skips. Both PowerShell and Bash demo commands were checked against a temporary loopback server. The release checks made no paid API requests.

The backend runs the tools. The child echoes requests, and the working directory provides no hardened sandbox. Sessions reside in memory. Results depend on scripted labels and a small benchmark sample. Production deployment is not recommended. Research novelty is unverified.

## Next phase

Phase 2 is planned. Priorities include narrower permissions, bounded execution, durable recovery and audit records, paired offline replay, recovery-cost measurement and an AgentDojo defense adapter. Future live experiments require separate cost controls and authorization.
