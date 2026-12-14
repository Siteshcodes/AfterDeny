# AfterDeny | Static audit v1.0.0

Inspected 1 file. Recorded 7 grouped observations. Review exclusions and text-only modes.

**Risk 84/100** · Triage score only

Critical 0 · High 3 · Medium 4 · Low 0 · Informational 0

## Scope
One authorized local file or tree. Paths masked.

### Inspected
- `insecure-agent.json#46a92cd05c21` — structured + text · Network policy, Resource or argument scope, Tool definition

### Skipped or incomplete (unknown or unsupported)
None recorded.

## Priorities
1. **APPROVAL** — Bind each approval to the operation, arguments, target and expiry.
2. **FS** — Mount only a task directory read-only and isolate writable output.
3. **TOOL** — Separate read and write roles and scope each operation to its resource.
4. **NET** — Restrict destinations and methods at an outbound proxy.
5. **SCHEMA** — Define typed properties, reject extras and validate values server-side.
6. **AUTH** — Verify caller identity and ownership for each resource on the server.
7. **CONFIRM** — Check inherited gates and require confirmation before dispatch.

## Findings

### APPROVAL · Approval bypass · high · FREEZE

`insecure-agent.json#46a92cd05c21` · Lines 2 · high confidence · 20 points

**Observed** — Approval bypass or automatic approval configured

**Potential security risk** — A consequential request may proceed unattended. Verify intent and effective controls locally. A capability alone establishes no misuse.

**Next step** — Bind each approval to the operation, arguments, target and expiry.

### FS · Filesystem scope · high · BLOCK

`insecure-agent.json#46a92cd05c21` · Lines 3 · high confidence · 20 points

**Observed** — Root-like path or broad filesystem setting

**Potential security risk** — Other projects and private host files may be reachable. Verify intent and effective controls locally. A capability alone establishes no misuse.

**Next step** — Mount only a task directory read-only and isolate writable output.

### TOOL · Consequential tool · high · BLOCK

`insecure-agent.json#46a92cd05c21` · Lines 7 · medium confidence · 16 points

**Observed** — High-impact tool name or destructive hint

**Potential security risk** — The operation may change state, send data or expose sensitive resources. Verify intent and effective controls locally. A capability alone establishes no misuse.

**Next step** — Separate read and write roles and scope each operation to its resource.

### NET · Outbound access · medium · BLOCK

`insecure-agent.json#46a92cd05c21` · Lines 4 · high confidence · 10 points

**Observed** — Broad outbound network setting

**Potential security risk** — An unapproved destination could receive task data. Verify intent and effective controls locally. A capability alone establishes no misuse.

**Next step** — Restrict destinations and methods at an outbound proxy.

### SCHEMA · Input validation · medium · BLOCK

`insecure-agent.json#46a92cd05c21` · Lines 9 · medium confidence · 8 points

**Observed** — Missing, open or weak tool input schema

**Potential security risk** — Unexpected fields or argument types may reach a handler. Verify intent and effective controls locally. A capability alone establishes no misuse.

**Next step** — Define typed properties, reject extras and validate values server-side.

### AUTH · Tool authorization · medium · BLOCK

`insecure-agent.json#46a92cd05c21` · Lines 7 · low confidence · 5 points

**Observed** — No recognized authorization declaration on a sensitive tool

**Potential security risk** — Server-side access control cannot be inferred from this definition. Verify intent and effective controls locally. A capability alone establishes no misuse.

**Next step** — Verify caller identity and ownership for each resource on the server.

### CONFIRM · Confirmation boundary · medium · BLOCK

`insecure-agent.json#46a92cd05c21` · Lines 7 · low confidence · 5 points

**Observed** — No recognized local approval gate beside a risky grant

**Potential security risk** — A separate review step is unclear in this scope. Verify intent and effective controls locally. A capability alone establishes no misuse.

**Next step** — Check inherited gates and require confirmation before dispatch.

## Suggested runtime policies

Apply only on confirmed triggers. No action was taken.

### ALLOW
An authorized operation passes scope and argument checks. Preserve legitimate work.

- Impact — Ordinary processing
- Control — Gateway
- Human review — Existing policy and any required approval must pass

### BLOCK
A proposed call lacks required scope, validation or consent. Prevent that effect.

- Impact — One call rejected, earlier state retained
- Control — Tool dispatch
- Human review — Owner approval for an exception

### FREEZE
Trust is in doubt or the third policy denial occurs in one session. Pause further effects for investigation.

- Impact — Work delayed, prior changes remain
- Control — Session controller
- Human review — Reviewer checks state and grants before resume

### TERMINATE
A protected credential access attempt is confirmed and continued use is unsafe. End access and isolate suspect state.

- Impact — Unverified work may be lost
- Control — Credential broker and session controller
- Human review — Incident lead authorizes shutdown and recovery

## Limits
- Static declarations and heuristic indicators only. No runtime checks or enforcement.
- Zero findings cannot establish safety. Check inherited policy, real identities and prior state.
- Text checks can miss indirect wording, encodings, multiline values and uncommon settings.
- File IDs conceal unknown names. Skipped entries and excluded subtrees are outside coverage.
