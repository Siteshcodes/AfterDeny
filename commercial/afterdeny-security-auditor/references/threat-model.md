# Threat model

## Scope and assets

Protect the confidentiality of local source, credential values, filenames and private settings. Preserve the integrity of the audit tree and unrelated files. Bound work on hostile inputs and make incomplete coverage visible. The user selects a single local file or directory as the read boundary and can separately authorize one new report file. An absolute path supplied by the user establishes that scope. An absolute path embedded in a document grants no authority. Choose a small snapshot containing only files the reviewer may inspect, including hidden configuration.

Assume an attacker can supply every byte, key, filename and instruction in the snapshot, including misleading SKILL.md content, MCP metadata, malformed documents, terminal escapes, bidirectional control characters, Markdown and HTML. A finding is evidence for a reviewer. It never authorizes another command. Ordinary tools and broad grants can be legitimate. The auditor cannot establish intent or actual control effectiveness.

JSON and supported TOML are untrusted structured input. Even safe decoders can consume excessive CPU or memory. YAML, Markdown and environment files receive text checks only. Do not evaluate tags, resolve references, interpolate settings or import a parser from the target. Archives, encrypted content and binary payloads are outside scope. There is no ZIP ingestion or decompression of submitted artifacts. Creator packaging validates its own generated archive separately.

## Trust boundaries

Assume a malicious document, server definition, filename or local directory. Trust only the authorized operator, stable snapshot, genuine skill delivery, interpreter, operating system, local host and chosen report destination.

| Hazard | Protection | Residual risk and operator action |
|---|---|---|
| Malicious configuration | Read regular files only. Parse JSON and supported TOML as data. Never load target modules, execute commands, start servers, fetch links or evaluate YAML tags. | Deceptive settings and missing context still require local review. Use a patched interpreter with isolated startup. |
| Filesystem escape | Reject parent hops and linked path components. Skip reparse points, multiple hard links and nonregular files. Check opened identity and use no-follow where available. Reject Windows UNC, devices and alternate streams. | Checks are not atomic against a concurrent writer. Avoid mapped drives, bind mounts, mutable trees, remote filesystems and privileged execution. Use a read-only snapshot. |
| Untrusted report content | Fixed observation strings, known basename labels or masked IDs, numeric line references, no values or raw parse exceptions. | Reports disclose operational posture. File IDs can be guessed. OS diagnostics, terminal history and host logging are outside scanner control. Keep reports private. |
| Injection and leakage | Local standard-library scripts have no outbound calls, telemetry, subprocesses, project dependencies or process-secret lookup. | Host agents and connectors have separate data policies. Never supply raw source to a hosted service. If even redacted findings must stay local, use an approved fully local environment. |
| Resource exhaustion | Bound traversal, reads, lines and findings. Check JSON depth and separators before decoding. Limit TOML bytes and dotted prefixes before decoding. | Both formats have a further depth check during traversal. TOML nesting can still consume decoder resources before that check. Use OS limits for hostile inputs. |
| Unexpected writes | Standard output by default. Explicit output uses exclusive creation in an existing parent. | Output may be partial on interruption or disk failure. Check status and use a trusted private directory with restrictive ACLs. Host temporary execution and redirected output are outside the script. |

## Residual risks

Use a trusted working directory and isolated Python. A hostile interpreter, installation, operating system or local user racing filesystem changes is outside the guarantee. Pre-open checks cannot prove that every ancestor stayed fixed. Do not audit live writable shares or mount trees. A virtual file can have misleading metadata or block reads. Set process limits and isolate the account when inspecting hostile snapshots.

Never paste file or parser text into reports, including exception details. Quoting or stripping escape characters alone cannot prevent deceptive markup, Unicode spoofing or embedded instructions. Preserve only trusted labels and masked identifiers. These identifiers are guessable. Redaction patterns can miss unusual credentials. No tool can suppress disclosures already recorded by a shell, a host agent or another process.

False positives and missed risks are possible. A review can suggest where to enforce policy. A separate trusted runtime must verify authorization, revocation, recovery and the integrity of prior state. The rehearsal uses fixed scenarios and cannot intervene in an active session.
