# Limits of v0.1.0

**Recommended use** · A single operator running a local demonstration with disposable synthetic data. Keep the service bound to loopback and use one server process. Do not attach production tools, real accounts or sensitive records.

## What the prototype can establish

The gateway evaluates structured proposals, applies local policy, changes session state and records events. A local test can check whether a synthetic file changed, whether a later call was rejected and whether a new session received fresh seed data.

## Where the guarantees end

- **Execution boundary.** The child process echoes input. The backend executes tools. Disposable directories provide working state, without hardened filesystem, process or network isolation. Calls outside the gateway are outside policy coverage.
- **Policy scope.** Tool names, argument shape, capabilities and simple thresholds cannot determine the full intent of a sequence of actions.
- **Containment.** Freeze gates subsequent protected requests. It does not pause the process. Termination targets the supervised child and local credential. Already completed effects and external provider access are outside this mechanism. Cleanup is attempted and reported.
- **Recovery.** Resume keeps existing state. Replacement starts from synthetic seed data and can discard legitimate work. No general sanitization or verified restoration exists. Administrator action supplies the current approval step.
- **Persistence and availability.** Session state is memory-resident. Local SQLite history can survive a restart, but the server does not reconstruct sessions from it. Timing in a scripted run gives no service-level guarantee.
- **Evidence.** SHA-256 links allow internal consistency checks. They provide no independent proof of completeness or authorship. Keep database files, local credentials and transcripts private.
- **Evaluation.** Trace labels, review timing and attacker behavior are scripted. The historical AgentDojo runs used no AfterDeny defense. Model results are limited to the sampled tasks and settings. Research novelty remains unverified.

AfterDeny is an experimental research prototype. It carries no certification or assurance against prompt injection, sandbox escape or unauthorized activity outside its supported paths. See the [security policy](../SECURITY.md) and [planned improvements](ROADMAP.md).
