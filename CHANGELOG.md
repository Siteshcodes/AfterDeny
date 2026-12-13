# Changelog

## v0.1.0 — Phase 1 Research Prototype

Initial release of AfterDeny for local, synthetic research.

### Included

- FastAPI REST endpoints, a WebSocket event stream and a YAML default-deny tool gateway.
- Session credentials, four policy responses, supervised echo subprocesses, administrator controls and disposable workspaces.
- SQLite events linked by SHA-256 digests and a chain verification endpoint.
- Four demo scenarios, scripted response comparisons, ticket availability and state-persistence experiments.
- A standalone OpenAI tool-calling adapter and an independent no-defense AgentDojo baseline runner.
- Offline tests, local reproduction instructions and a GitHub Actions workflow.

### Scope

The backend performs synthetic tool operations. The child process demonstrates lifecycle control. Hardened execution isolation, durable session recovery and AgentDojo defense integration remain [planned work](docs/ROADMAP.md). See the [release notes](docs/RELEASE_NOTES.md) for results and limitations.
