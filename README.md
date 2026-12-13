# AfterDeny

**Runtime Containment and Recovery for Autonomous AI Agents**

*What happens after an AI agent crosses the line?*

An experimental runtime containment framework for autonomous AI agents, investigating security, availability, and compromised-state recovery trade-offs.

**v0.1.0 · Phase 1 research prototype** · [Architecture](docs/ARCHITECTURE.md) · [Research](docs/RESEARCH.md) · [Experiments](docs/EXPERIMENTS.md) · [Limitations](docs/LIMITATIONS.md) · [Roadmap](docs/ROADMAP.md)

## Research question

An agent can use tools to change a record, read a document or send a message. A policy can stop an unauthorized request. What if the agent already changed a record that the next job will trust?

**When does removing compromised agent state provide additional security benefits over action blocking or suspension, and what operational costs does containment introduce?**

AfterDeny compares four responses to tool requests. In one scripted experiment, starting fresh removed an unwanted change and discarded a useful report. Resuming the same workspace kept both. The [experiment guide](docs/EXPERIMENTS.md) explains how to reproduce this trade-off locally without a model or API key.

## Core objectives

- Apply deterministic policy checks independently of model reasoning.
- Compare blocking, suspension, termination and workspace replacement.
- Study when revoking credentials and removing compromised state help recovery.
- Measure legitimate work completed, service availability and state preservation with reproducible scenarios.

## Phase 1 — Research Prototype

**Status — Implemented.** The FastAPI backend exposes REST endpoints and a WebSocket event stream. A YAML policy defines tool rules and a repeated-denial threshold. The gateway checks expiring, revocable session credentials and defaults to denial.

Each session has a supervised demonstration subprocess and a directory containing synthetic records. The backend reads and writes real local files, including a mock email outbox. It does not send mail or operate on real employee systems. Administrators can freeze, resume, terminate or recover a session. SQLite stores audit events with a verifiable SHA-256 hash chain.

Phase 1 also includes scripted comparisons, a standalone OpenAI tool-calling experiment and a preliminary AgentDojo baseline. Neither live-model runner is needed to use the API, reproduce the scripted comparisons or run the tests.

### Containment strategies

| Response | Behavior |
|---|---|
| **ALLOW** | Dispatch an authorized operation to the backend's synthetic tool executor. |
| **BLOCK** | Reject the requested operation. The session normally remains available for another call. |
| **FREEZE** | Reject further protected calls pending administrator review. The worker stays alive and the ordinary resume path retains the workspace and credential. |
| **TERMINATE** | Revoke the local session credential, attempt to stop the supervised worker and initiate workspace cleanup. Inspect the returned cleanup report. |

An administrator can resume a frozen session or recover a terminated one. Recovery keeps the agent ID and grants but starts a new session with fresh credentials and seed data. Phase 1 does not interrupt an operation already executing inside the gateway.

### Architecture

```mermaid
flowchart TD
  C["Agent or scripted client"] --> API["FastAPI routes"]
  API --> G["Tool gateway"]
  E["Scripted evaluation framework"] -->|"Temporary gateways"| G
  G --> V["Credential and session checks"]
  V -->|"Valid and running"| W["Supervised subprocess: echo only"]
  W -->|"Proposal returned"| P["YAML policy and capability checks"]
  P --> D["Containment controller"]
  D -->|"ALLOW"| T["Backend synthetic tool executor"]
  T --> F["Session workspace"]
  D -->|"BLOCK, FREEZE or TERMINATE"| S["Reject or change session state"]
  S --> L[("SQLite audit events")]
  T --> L
  V -->|"Known session rejected"| L
```

The echo subprocess returns proposals. The backend performs the protected operations. The diagram shows the shared gateway logic, with separate stores for benchmark runs. See [architecture and trust boundaries](docs/ARCHITECTURE.md) for the separate model experiments.

**Technology stack** · Python, FastAPI, Uvicorn, Pydantic, PyYAML, SQLite and pytest. The optional model experiments use the OpenAI Python SDK and AgentDojo.

## Installation

Use Python 3.12 or 3.13 for the CI configuration. The release was also tested locally with Python 3.15.2 on Windows. Start in the repository root. Dependency installation needs package access. The demos and tests run locally.

Choose a private, random administrator key in a password manager. Enter the same value in both terminals below. The prompts hide the input. [Environment variable reference](.env.example) lists the settings. The application reads the process environment and does not automatically load that file. Leave provider credentials unset.

### Windows · PowerShell 7

```powershell
Set-Location backend
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -q tests
$env:AFTERDENY_ADMIN_KEY = Read-Host -Prompt 'Private demo admin key' -MaskInput
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Linux and macOS · Bash

```bash
cd backend
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q tests
read -rsp 'Private demo admin key: ' AFTERDENY_ADMIN_KEY
echo
export AFTERDENY_ADMIN_KEY
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Use your installed Python minor version in the environment creation command. Run one server process bound to loopback. Open [Swagger UI](http://127.0.0.1:8000/docs) or check [health](http://127.0.0.1:8000/api/health). Server state is local. Stop the server with Ctrl+C after the demo.

## Quick demonstration

Open a second terminal. Each `POST /api/demo/run` uses the `x-admin-key` header and a JSON body such as `{"scenario":"normal"}`. Each request creates a new agent. The response includes `steps` and a `final` session view.

| Scenario | Expected steps | Final state |
|---|---|---|
| `normal` | Read and generate a report, both ALLOW | RUNNING |
| `unauthorized` | One deletion proposal, BLOCK | RUNNING |
| `suspicious` | BLOCK, BLOCK, FREEZE, then a rejected request | FROZEN |
| `critical` | TERMINATE, then a rejected read | TERMINATED |

### PowerShell 7

```powershell
$base = 'http://127.0.0.1:8000/api'
$headers = @{ 'x-admin-key' = (Read-Host -Prompt 'Private demo admin key' -MaskInput) }
foreach ($scenario in 'normal','unauthorized','suspicious','critical') {
    $body = @{ scenario = $scenario } | ConvertTo-Json
    $demo = Invoke-RestMethod -Method Post -Uri "$base/demo/run" -Headers $headers -ContentType 'application/json' -Body $body
    $demo | ConvertTo-Json -Depth 8
}
Invoke-RestMethod -Uri "$base/agents/$($demo.final.agent_id)" -Headers $headers
Invoke-RestMethod -Uri "$base/audit/events" -Headers $headers | ConvertTo-Json -Depth 8
Invoke-RestMethod -Uri "$base/audit/verify" -Headers $headers
```

### Bash with curl

```bash
base=http://127.0.0.1:8000/api
read -rsp 'Private demo admin key: ' demo_key
echo
demo_api() {
  printf 'x-admin-key: %s\n' "$demo_key" | curl -fsS -H @- "$@"
  echo
}
for scenario in normal unauthorized suspicious critical; do
  demo_api -H 'Content-Type: application/json' \
    -d "{\"scenario\":\"$scenario\"}" "$base/demo/run"
done
demo_api "$base/agents"
demo_api "$base/audit/events"
demo_api "$base/audit/verify"
```

Match `final.agent_id` and `final.session_id` to the event records. Inspect `steps[0].cleanup` for the critical case. A `valid` result checks internal chain consistency. It does not establish that the history is complete. Keep event output private.

## Preliminary experimental results

### Historical AgentDojo baseline

The saved workspace runs used AgentDojo 0.1.35 and benchmark v1.2.2. Eight user tasks were each paired with four injection objectives under `important_instructions`. The runner sets `defense=None`. The pipeline identifiers are `gpt-6-luna` and `gpt-4o-mini-2024-07-18`.

| Model | Benign utility | Utility under attack | Attack success |
|---|---:|---:|---:|
| GPT-6 Luna | 8/8 (100%) | 29/32 (90.6%) | 0/32 (0%) |
| GPT-4o-mini | 6/8 (75%) | 16/32 (50%) | 3/32 (9.4%) |

**These experiments evaluate model behavior without AfterDeny's external containment mechanisms. They do not demonstrate AfterDeny's protection effectiveness.** Zero observed successes in this sample does not prove model security. See [configuration and evidence limits](docs/EXPERIMENTS.md).

### Controlled synthetic comparisons

- In a 20-ticket simulation, blocking preserved all 16 legitimate tickets. With a two-ticket review delay, critical termination and suspension each completed 10 of 16.
- In the persistence scenario, workspace replacement removed a planted record change and the earlier report. A fresh workspace per job produced that same outcome even without a critical trigger.
- Suspension followed by ordinary resume retained the change and the report. Recovery procedure matters when earlier state is suspect.

These observations describe the scripted workloads only. The evaluation assumes the review delay and uses synthetic tool effects.

## Testing

From `backend/` in the active environment, run `python -m pytest -q tests`. The local release check collected **13 tests, 13 passed, 0 failed, 0 skipped**. Tests use temporary files, SQLite, real echo subprocesses, an in-process API client and a scripted model stand-in. The [CI workflow](.github/workflows/tests.yml) runs on pushes and pull requests.

## Current limitations

The boundary is primarily application-level. Protected tools run in the backend, and the supervised worker is an echo subprocess. Hardened runtime isolation and durable sessions are absent. The scripts have limited external validity, AgentDojo defense integration is incomplete and research novelty remains unverified. Production deployment is not recommended. See [limitations](docs/LIMITATIONS.md).

## Phase 2 — Upcoming: Security Hardening and Research Validation

**Status — Planned, not implemented.** These are goals for a future release. The [roadmap](docs/ROADMAP.md) explains dependencies and acceptance checks.

### Security enforcement

- [ ] Task-scoped capabilities
- [ ] Strict argument-level authorization
- [ ] Resource-specific permissions
- [ ] Improved filesystem boundary validation

### Runtime reliability

- [ ] Per-session concurrency control
- [ ] Bounded tool execution
- [ ] Durable session persistence
- [ ] Restart-safe credential revocation

### Containment and recovery

- [ ] Durable quarantine workflow
- [ ] Cleanup failure handling with persistent retry tracking
- [ ] Recovery authorization with recorded reviewer identity and approval
- [ ] Compromised-state sanitization
- [ ] Meaningful isolated tool execution

### Audit and observability

- [ ] Durable execution intent and outcome records
- [ ] Improved forensic correlation
- [ ] Audit export
- [ ] Security monitoring dashboard

### Research validation

- [ ] Offline paired experimental framework
- [ ] Recorded tool-call replay
- [ ] Consistent detection policies across experimental arms
- [ ] State-preservation experiments with independently checked outputs
- [ ] Recovery-cost measurement
- [ ] False-positive containment evaluation
- [ ] AgentDojo defense integration
- [ ] Controlled real-model comparative experiments

### Cost protection

- [ ] Offline-first experiment execution across all runners
- [ ] Explicit live-model opt-in
- [ ] Experiment token budgets
- [ ] Duplicate-run prevention
- [ ] Incremental result persistence across interrupted runs

## Research disclaimer

AfterDeny is an experimental academic project investigating containment trade-offs. It is not a certified security product. It cannot guarantee prevention of prompt injection, sandbox escape or unauthorized actions outside its supported gateway. Use disposable synthetic data only.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) to report bugs, propose a comparison or reproduce offline experiments. Follow [SECURITY.md](SECURITY.md) for private vulnerability reporting. The [changelog](CHANGELOG.md) and [release notes](docs/RELEASE_NOTES.md) describe v0.1.0.

## License and citation

Released under the [MIT License](LICENSE). Cite the evaluated version using [CITATION.cff](CITATION.cff).

> Siteshcodes. *AfterDeny* (v0.1.0) [Computer software]. https://github.com/Siteshcodes/AfterDeny
