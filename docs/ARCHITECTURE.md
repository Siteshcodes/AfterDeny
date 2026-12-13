# Phase 1 architecture

[AfterDeny v0.1.0](../README.md) has a single-process FastAPI service, a local evaluation library and two optional model experiment entry points. They share some code but use different execution paths.

## Request and recovery flow

```mermaid
sequenceDiagram
    participant A as Client
    participant G as Backend gateway
    participant W as Echo subprocess
    participant P as Policy in backend
    participant F as Synthetic workspace
    participant L as SQLite events
    A->>G: Propose a tool call with a session credential
    G->>G: Validate current session, credential and state
    alt Valid and running
        G->>W: Send proposal over stdin
        W-->>G: Echo JSON over stdout
        G->>P: Evaluate tool, arguments and denial count
        P-->>G: Decision and rule
        G->>G: Check capability on allowed calls
        alt ALLOW
            G->>F: Execute synthetic tool in backend
            F-->>G: Return local result
        else BLOCK
            G->>G: Reject this operation
        else FREEZE
            G->>G: Change state to FROZEN
        else TERMINATE
            G->>G: Revoke local token
            G->>W: Attempt stop
            G->>F: Attempt cleanup
            G->>L: Append termination and cleanup report
        end
        G->>L: Append tool request event
        G-->>A: Decision, state and result or cleanup
    else Invalid credential or inactive known session
        G->>L: Record rejection
        G-->>A: Reject request
    end
```

This diagram covers ordinary requests to a known session. Unknown identifiers, worker errors and storage failures have separate paths. All gateway operations shown are logical steps inside the backend except the child process and storage.

## Source map

| Module | Responsibility |
|---|---|
| [main.py](../backend/app/main.py) | Creates the ASGI application, manages lifespan, distinguishes administrator and session requests, serves demo and benchmark routes, polls events for WebSocket clients |
| [policy.py](../backend/app/policy.py) and [constitution.yaml](../backend/policies/constitution.yaml) | Validate YAML rules at startup. Match tool names, check the names and string types of allowed arguments and apply a repeated-denial rule |
| [core.py](../backend/app/core.py) | Owns the session registry, local credential checks, gateway lock, lifecycle, synthetic executor, audit chain and cleanup reports |
| [worker.py](../backend/app/worker.py) | Copies input lines to output. It has no agent reasoning or tool execution loop |
| [benchmark.py](../backend/app/benchmark.py) | Creates temporary gateways for scripted response variants, ticket availability and state persistence |
| [llm_agent.py](../backend/app/llm_agent.py) | Separate Responses API experiment. Checks proposed email recipients before dispatching ordinary calls to a temporary gateway |
| [baseline.py](../backend/experiments/baseline.py) | Independent AgentDojo workspace evaluation using the benchmark's own model and tool pipeline |

## Session control

A local operator supplies `x-admin-key` for administration. `POST /api/agents` returns an agent ID, a session ID and a token. Store the token privately. Protected calls use `POST /api/agents/{agent_id}/execute`, `Authorization: Bearer <session-token>` and a body such as `{"tool":"read_report","args":{}}`. The default token lifetime is 900 seconds. A policy denial can return HTTP 200 with a BLOCK decision, so callers should inspect the response body.

The administrator can use `GET /api/agents/{agent_id}` or post an action to `/api/agents/{agent_id}/{action}`.

| Action | Meaning |
|---|---|
| `freeze` | Move RUNNING to FROZEN and prevent further protected calls |
| `resume` | Restore a frozen session, reset its violation count and keep the existing working state and credential lifetime |
| `terminate` | Revoke access and attempt worker and directory cleanup. Check `worker_stopped`, `workspace_removed` and `errors` |
| `recover` | Replace a terminated session with a new ID, worker, credential and seeded directory under the same agent ID and capabilities |

Approval in Phase 1 means an administrator invokes a control route. There is no separate reviewer queue. The service keeps the registry in memory. Use one process. A restart loses the registry, even when the SQLite history remains.

## Policy, state and audit

The supplied rules permit reading or generating reports, reading selected public files, updating a demo record and writing a mock outbox. Deletion is blocked, transfer requests trigger review, and credential access proposals trigger termination. Unknown tools default to denial. The third repeated deletion in the suspicious demo triggers FREEZE. Rule matching does not establish the user's intent.

The default service data path is `backend/data/`. Workspace files are per session. Local events live in `audit.db` outside those directories. Each stored event links its JSON body to the preceding SHA-256 digest. `GET /api/audit/events` reads the history. `GET /api/audit/verify` checks the links. The administrator WebSocket at `/ws/events` replays events and polls for new entries. Keep credentials and socket URLs private.

## Trust boundaries

The service trusts the local operator, policy, application code and host. The process boundary around the echo is separate from the application-level checks on tool requests. A directory is disposable working state, without an OS-enforced sandbox. The optional live-model paths are outside normal API startup. See [limitations](LIMITATIONS.md) and [experiment definitions](EXPERIMENTS.md).
