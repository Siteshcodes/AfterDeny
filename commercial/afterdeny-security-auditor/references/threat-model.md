# Threat model

Assume a malicious document, server definition, filename or local directory. Trust only the authorized operator, stable snapshot, genuine skill delivery, interpreter, operating system, local host and chosen report destination.

| Hazard | Protection | Residual risk and operator action |
|---|---|---|
| Malicious configuration | Read regular files only. Parse JSON and supported TOML as data. Never load target modules, execute commands, start servers, fetch links or evaluate YAML tags. | Deceptive settings and missing context still require local review. Use a patched interpreter with isolated startup. |
| Filesystem escape | Reject parent hops and linked path components. Skip reparse points, multiple hard links and nonregular files. Check opened identity and use no-follow where available. Reject Windows UNC, devices and alternate streams. | Checks are not atomic against a concurrent writer. Avoid mapped drives, bind mounts, mutable trees, remote filesystems and privileged execution. Use a read-only snapshot. |
| Untrusted report content | Fixed observation strings, known basename labels or masked IDs, numeric line references, no values or raw parse exceptions. | Reports disclose operational posture. File IDs can be guessed. OS diagnostics, terminal history and host logging are outside scanner control. Keep reports private. |
| Injection and leakage | Local standard-library scripts have no outbound calls, telemetry, subprocesses, project dependencies or process-secret lookup. | Host agents and connectors have separate data policies. Never supply raw source to a hosted service. If even redacted findings must stay local, use an approved fully local environment. |
| Resource exhaustion | Bound traversal, reads, lines, findings and nesting checks. Avoid arbitrary pattern input. | Parsing precedes structural depth checks. Resource bounds do not limit every CPU or memory cost. Use OS limits for hostile inputs. |
| Unexpected writes | Standard output by default. Explicit output uses exclusive creation in an existing parent. | Output may be partial on interruption or disk failure. Check status and use a trusted private directory with restrictive ACLs. Host temporary execution and redirected output are outside the script. |

False positives and missed risks are possible. A review can suggest where to enforce policy, but requires separate engineering and evidence to establish that a gateway controls all relevant operations.
